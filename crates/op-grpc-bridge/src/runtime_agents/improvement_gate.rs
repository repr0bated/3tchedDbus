//! A6. Only the controller owns the pins, measured outcomes and acceptance
//! decision. The builder receives a bounded, read-only proposal prompt.
use super::*;
use op_agents::improvement::{MeasuredWork, WorkUnit, work_objective};
use serde::{Deserialize, Serialize};

const BASE: &str = "base_step:current";
const SEARCH: &str = "search";
const INPUT_BYTES: usize = step::STATE_BYTES + step::MESSAGE_BYTES + step::FACTS_BYTES;
const OUTPUT_BYTES: usize = step::STATE_BYTES + step::OUT_ACTIONS_BYTES;

#[derive(Serialize, Deserialize)]
struct Pin {
    digest: String,
    previous: Option<String>,
    estimate: Option<ReplayScore>,
    #[serde(default)]
    follows_base: bool,
    #[serde(default)]
    held: bool,
}

struct Binding {
    pin: Pin,
    revision: Option<u64>,
    base_revision: Option<u64>,
}

#[derive(Serialize, Deserialize)]
struct Recording {
    sequence: u64,
    digest: String,
    input: String,
    turn: Option<Turn>,
    work: Option<MeasuredWork>,
}

#[derive(Default)]
struct History {
    rows: Vec<Recording>,
    stale: usize,
    mixed: bool,
}

fn work_unit(id: &str) -> WorkUnit {
    if id == SEARCH { WorkUnit::SearchWork } else { WorkUnit::SettledRootSteps }
}

impl History {
    fn measured(&self) -> usize {
        self.rows.iter().filter(|row| row.turn.is_some() && row.work.is_some()).count()
    }

    fn unmetered(&self) -> usize {
        self.rows.iter().filter(|row|
            matches!(row.turn, Some(Turn::Finished | Turn::Failed)) && row.work.is_none()
        ).count()
    }

    fn missing(&self) -> Option<&'static str> {
        if self.mixed {
            Some("unknown or mixed units in measured history")
        } else if self.unmetered() != 0 {
            Some("terminal outcomes lack attributable settled work")
        } else if self.measured() >= improvement::MIN_REPLAY as usize {
            None
        } else if self.rows.is_empty() && self.stale != 0 {
            Some("recordings belong to another version")
        } else if self.rows.iter().any(|row| row.turn.is_none()) {
            Some("insufficient completed outcomes for this version")
        } else {
            Some("insufficient measured history for this version")
        }
    }
}

struct Goals {
    owner: String,
    value: StepGoalsInput,
    revision: u64,
    digest: String,
}

fn update(key: String, expected_revision: Option<u64>, value: &impl Serialize) -> Result<OrchestrationRecordUpdate, RuntimeError> {
    Ok(OrchestrationRecordUpdate { key, expected_revision, value: serde_json::to_value(value)? })
}

fn digest(value: &impl Serialize) -> Result<String, RuntimeError> {
    recipes::digest(value).map_err(RuntimeError::before_effect)
}

fn recording_key(id: &str, sequence: u64) -> String {
    format!("step_recording:{id}:{:020}", sequence % improvement::RECORDINGS)
}

fn failed_key(id: &str, candidate: &str) -> String {
    format!("step_failure:{id}:{candidate}")
}

impl AgentController<'_> {
    fn step_record(&self, key: &str) -> Result<Option<OrchestrationRecord>, RuntimeError> {
        self.core().agent_shared_get(key).map_err(RuntimeError::before_effect)
    }

    fn commit_steps(&self, ctx: &BackendContext<'_>, updates: Vec<OrchestrationRecordUpdate>) -> Result<(), RuntimeError> {
        self.core().agent_shared_cas_records(ctx.operation, updates).map_err(RuntimeError::before_effect)?;
        Ok(())
    }

    fn step_binding(&self, id: &str) -> Result<Binding, RuntimeError> {
        let record = self.step_record(&format!("step_pin:{id}"))?;
        let revision = record.as_ref().map(|r| r.revision);
        if let Some(record) = record {
            let pin: Pin = serde_json::from_value(record.value)?;
            if pin.held || !pin.follows_base {
                return Ok(Binding { pin, revision, base_revision: None });
            }
        }
        let base = if id == SEARCH { None } else { self.step_record(BASE)? };
        let base_revision = base.as_ref().map(|r| r.revision);
        let pin = match base {
            Some(record) => serde_json::from_value(record.value)?,
            None => Pin {
                digest: if id == SEARCH { runtime_step::SEARCH_STEP_DIGEST } else { runtime_step::BASE_STEP_DIGEST }.into(),
                previous: None, estimate: None, follows_base: id != SEARCH, held: false,
            },
        };
        Ok(Binding { pin, revision, base_revision })
    }

    /// Never trust a stale step pointer or a copy of the goals in a request's
    /// private projection. A held agent stays on the exact bytes it held.
    pub(super) fn project_step(&self, agent: &mut AgentRecord) -> Result<(), RuntimeError> {
        let id = &agent.agent_id;
        let binding = self.step_binding(id)?;
        agent.step_digest = Some(binding.pin.digest);
        agent.previous_step_digest = binding.pin.previous;
        agent.step_goals = None;
        if let Some(record) = self.step_record(&format!("step_goals:{id}"))?
            && let Some(owner) = record.value["owner"].as_str()
            && self.core().agent_owner_approved(owner, "set_step_goals").map_err(RuntimeError::before_effect)?
        {
            agent.step_goals = Some(json!({"digest": record.value["digest"], "goals": {
                "intent": record.value["goals"]["intent"],
            }}));
        }
        if let Some(record) = self.step_record(&format!("step_progress:{id}"))? {
            let progress: StepProgress = serde_json::from_value(record.value)?;
            agent.results = progress.lifetime;
        }
        Ok(())
    }

    pub(super) fn hold_step(&self, agent: &AgentRecord) -> Result<Option<OrchestrationRecordUpdate>, RuntimeError> {
        let mut binding = self.step_binding(&agent.agent_id)?;
        if agent.pinned_step() != Some(binding.pin.digest.as_str()) {
            return Err(RuntimeError::review("agent step changed before hold"));
        }
        binding.pin.held = agent.status != AgentStatus::Active || agent.held_version.is_some();
        Ok(Some(update(format!("step_pin:{}", agent.agent_id), binding.revision, &binding.pin)?))
    }

    pub(super) fn step_progress(&self, _scope: &StateScope, id: &str) -> Result<(StepProgress, Option<u64>), RuntimeError> {
        let (mut progress, revision): (StepProgress, _) = match self.step_record(&format!("step_progress:{id}"))? {
            Some(record) => (serde_json::from_value(record.value)?, Some(record.revision)),
            None => (StepProgress::default(), None),
        };
        // A shared rollback changes the base for every follower at once.
        // Old observers cannot keep an obsolete watch alive or suppress the
        // next attempt merely because they have not received a new request.
        let pin = self.step_binding(id)?.pin;
        if progress.digest != pin.digest {
            if let Some(estimate) = pin.estimate {
                progress.start_watch(&pin.digest, estimate);
            } else if !progress.digest.is_empty() {
                progress.restore(&pin.digest);
            }
        }
        Ok((progress, revision))
    }

    pub(super) fn takes_requests(&self, scope: &StateScope, id: &str) -> Result<bool, RuntimeError> {
        Ok(self.step_progress(scope, id)?.0.takes_requests(now_ms()))
    }

    pub(super) fn trial_update(&self, ctx: &BackendContext<'_>, id: &str) -> Result<Option<OrchestrationRecordUpdate>, RuntimeError> {
        let (mut progress, revision) = self.step_progress(&private_scope(ctx), id)?;
        if !progress.on_trial() { return Ok(None); }
        let now = now_ms();
        if !progress.takes_requests(now) {
            return Err(RuntimeError::review("agent is resting or already serving its one trial"));
        }
        progress.last_trial_unix_ms = now;
        Ok(Some(update(format!("step_progress:{id}"), revision, &progress)?))
    }

    pub(super) fn begin_trial(&self, ctx: &BackendContext<'_>, id: &str) -> Result<(), RuntimeError> {
        if let Some(trial) = self.trial_update(ctx, id)? {
            self.commit_steps(ctx, vec![trial])?;
        }
        Ok(())
    }

    /// Do not project opaque private state, fact bindings, text, hashes of
    /// text or spare bytes. Never replay a redacted buffer as if it were the
    /// original input: inputs without a lossless numeric projection abstain.
    pub(super) fn record_step_replay(&self, ctx: &BackendContext<'_>, id: &str, sequence: u64, input: &StepInputs) {
        let record = || -> Result<(), RuntimeError> {
            if input.state[step::STATE_HEADER_BYTES..].iter().any(|b| *b != 0)
                || StepState::decode(&input.state).is_err()
                || StepMessage::decode(&input.message).is_err()
                || step::StepFacts::decode(&input.facts).is_err()
            {
                return Ok(());
            }
            let key = recording_key(id, sequence);
            let existing = self.step_record(&key)?;
            if existing.as_ref().and_then(|r| r.value["sequence"].as_u64()).is_some_and(|n| n >= sequence) {
                return Ok(());
            }
            let mut raw = Vec::with_capacity(INPUT_BYTES);
            raw.extend_from_slice(&input.state);
            raw.extend_from_slice(&input.message);
            raw.extend_from_slice(&input.facts);
            let row = Recording {
                sequence, digest: self.step_binding(id)?.pin.digest,
                input: improvement::pack(&raw), turn: None, work: None,
            };
            self.commit_steps(ctx, vec![update(key, existing.map(|r| r.revision), &row)?])
        };
        if let Err(error) = record() {
            tracing::warn!(agent_id = id, %error, "step recording unavailable; omitted from replay");
        }
    }

    fn step_recordings(&self, id: &str, version: &str) -> Result<History, RuntimeError> {
        let prefix = format!("step_recording:{id}:");
        let mut history = History::default();
        for (key, record) in self.core().agent_shared_list(&prefix, None, 256).map_err(RuntimeError::before_effect)? {
            let row: Recording = serde_json::from_value(record.value)?;
            if key != recording_key(id, row.sequence) { continue; }
            if row.digest == version {
                history.mixed |= row.work.is_some_and(|work| work.count == 0 || work.unit != work_unit(id));
                history.rows.push(row);
            } else {
                history.stale += 1;
            }
        }
        history.rows.sort_unstable_by_key(|r| r.sequence);
        Ok(history)
    }

    fn not_eligible(
        &self, ctx: &BackendContext<'_>, id: &str, version: &str, history: &History, reason: &str,
    ) -> Result<Option<EffectOutcome>, RuntimeError> {
        let key = format!("step_watch:{id}");
        let record = self.step_record(&key)?;
        let mut decision = json!({
            "status": "not_eligible", "agent_id": id, "digest": version, "reason": reason,
            "current_records": history.rows.len(), "other_version_records": history.stale,
            "unknown_outcomes": history.rows.iter().filter(|row| row.turn.is_none()).count(),
            "unmetered_terminal": history.unmetered(), "mixed_units": history.mixed,
            "measured": history.measured(), "minimum": improvement::MIN_REPLAY,
            "supported_objective": "work_per_finished_request", "work_unit": work_unit(id),
            "provider_called": false,
        });
        if record.as_ref().is_some_and(|r| r.value["decision"] == decision) { return Ok(None); }
        decision = json!({"run_id": ctx.operation_id, "decision": decision});
        self.commit_steps(ctx, vec![update(key, record.map(|r| r.revision), &decision)?])?;
        Ok(None)
    }

    pub(super) fn record_turn(&self, ctx: &BackendContext<'_>, id: &str, version: &str, turn: Turn) -> Result<(), RuntimeError> {
        self.count_turn(ctx, id, version, turn, None, None)
    }

    /// The settled fence total is charged once, on its terminal outcome.
    /// No intermediate turn, delegated request, or child gets that total.
    pub(super) fn record_root_outcome(
        &self, ctx: &BackendContext<'_>, id: &str, sequence: u64, version: &str, turn: Turn, ws: &WorkstackRecord,
    ) -> Result<(), RuntimeError> {
        let work = if id != SEARCH && matches!(turn, Turn::Finished | Turn::Failed)
            && ws.lead_agent_id.as_deref() == Some(id)
        {
            self.root_work_units(ctx, ws)?.filter(|n| *n != 0)
                .map(|count| MeasuredWork { unit: WorkUnit::SettledRootSteps, count })
        } else { None };
        self.count_turn(ctx, id, version, turn, Some(sequence), work)
    }

    pub(super) fn record_step_outcome(
        &self, ctx: &BackendContext<'_>, id: &str, sequence: u64, version: &str, turn: Turn, units: Option<u64>,
    ) -> Result<(), RuntimeError> {
        if id != SEARCH { return Err(refused("only Search supplies measured source work")); }
        let work = units.filter(|n| *n != 0).map(|count| MeasuredWork { unit: WorkUnit::SearchWork, count });
        self.count_turn(ctx, id, version, turn, Some(sequence), work)
    }

    fn count_turn(
        &self, ctx: &BackendContext<'_>, id: &str, version: &str, turn: Turn, sequence: Option<u64>, work: Option<MeasuredWork>,
    ) -> Result<(), RuntimeError> {
        let binding = self.step_binding(id)?;
        // A delayed completion from a previous version cannot advance or
        // undo the watch on the new one.
        if binding.pin.digest != version { return Ok(()); }
        let mut updates = Vec::new();
        if let Some(sequence) = sequence {
            let key = recording_key(id, sequence);
            if let Some(record) = self.step_record(&key)? {
                let mut row: Recording = serde_json::from_value(record.value)?;
                if row.sequence == sequence && row.digest == version {
                    if row.turn.is_some() { return Ok(()); }
                    row.turn = Some(turn);
                    row.work = work;
                    updates.push(update(key, Some(record.revision), &row)?);
                }
            }
        }
        let (mut progress, revision) = self.step_progress(&private_scope(ctx), id)?;
        if revision.is_none() && let Some(agent) = self.step_record(&agent_key(id))? {
            progress.lifetime = parse(&agent.value["results"])?;
        }
        let watching = progress.watch_estimate.is_some();
        // A missing or overwritten recording cannot establish attribution.
        let measured = work.filter(|_| !updates.is_empty());
        let reason = progress.record_measured(version, turn, now_ms(), measured, id == SEARCH);
        progress.lifetime.validate().map_err(RuntimeError::before_effect)?;
        if watching && let Some(reason) = reason {
            self.restore_updates(ctx, id, binding, &mut progress, &reason, &mut updates)?;
        }
        updates.push(update(format!("step_progress:{id}"), revision, &progress)?);
        self.commit_steps(ctx, updates)
    }

    fn restore_updates(
        &self, ctx: &BackendContext<'_>, id: &str, binding: Binding, progress: &mut StepProgress,
        reason: &str, updates: &mut Vec<OrchestrationRecordUpdate>,
    ) -> Result<(), RuntimeError> {
        let pin = binding.pin;
        let previous = pin.previous.ok_or_else(|| refused("watched step lacks previous version"))?;
        runtime_step::load_admitted_step(self.runtime, &previous)?;
        let shared = pin.follows_base && !pin.held;
        let restore = Pin {
            digest: previous, previous: None, estimate: None, follows_base: shared, held: pin.held,
        };
        let (key, revision) = if shared { (BASE.to_owned(), binding.base_revision) }
            else { (format!("step_pin:{id}"), binding.revision) };
        updates.push(update(key, revision, &restore)?);
        if let Some(record) = self.load_agent_record_envelope(&private_scope(ctx), id)? {
            let mut agent: AgentRecord = serde_json::from_value(record.value)?;
            if agent.pinned_step() != Some(pin.digest.as_str()) {
                return Err(RuntimeError::review("step changed during rollback"));
            }
            agent.step_digest = Some(restore.digest.clone());
            agent.previous_step_digest = None;
            agent.results = progress.lifetime.clone();
            agent.revision = record.revision.checked_add(1).ok_or_else(|| refused("agent revision exhausted"))?;
            agent.updated_at_unix_ms = now_ms();
            agent.validate().map_err(RuntimeError::before_effect)?;
            updates.push(update(agent_key(id), Some(record.revision), &agent)?);
        }
        let failure = failed_key(id, &pin.digest);
        let gate = self.step_record(&step_key(&pin.digest))?;
        updates.push(update(failure.clone(), self.step_record(&failure)?.map(|r| r.revision), &json!({
            "agent_id": id, "run_id": ctx.operation_id, "status": "rolled_back", "reason": reason,
            "digest": pin.digest, "restored": restore.digest, "base": shared,
            "gate_steps_run": gate.as_ref().map(|r| &r.value["gate_steps_run"]),
        }))?);
        progress.restore(&restore.digest);
    }

    /// Called by all three contracts. Include these updates with the attempt
    /// or submission in one shared CAS, never as a separate preflight write.
    pub(super) fn attempt_updates(&self, id: &str, limits: &StepLimits, quote: u64) -> Result<Vec<OrchestrationRecordUpdate>, RuntimeError> {
        let day = chrono::Utc::now().format("%Y-%m-%d").to_string();
        let counter = |record: &Option<OrchestrationRecord>, field: &str| -> Result<u64, RuntimeError> {
            match record {
                Some(record) => record.value[field].as_u64().ok_or_else(|| refused("invalid improvement counter")),
                None => Ok(0),
            }
        };
        let attempt_key = format!("improve_attempts:{id}:{day}");
        let attempts = self.step_record(&attempt_key)?;
        let count = counter(&attempts, "count")?;
        let revision = attempts.map(|r| r.revision);
        if count >= u64::from(limits.max_attempts_per_day.min(3)) {
            return Err(RuntimeError::review("daily improvement limit reached"));
        }
        let spend_key = format!("improve_spend:all:{day}");
        let spending = self.step_record(&spend_key)?;
        let spent = counter(&spending, "spent_microunits")?;
        let spend_revision = spending.as_ref().map(|r| r.revision);
        let ceiling = match spending {
            Some(record) => record.value["limit_microunits"].as_u64()
                .unwrap_or(limits.max_spend_microunits).min(limits.max_spend_microunits),
            None => limits.max_spend_microunits,
        };
        let reserved = spent.checked_add(quote).filter(|n| *n <= ceiling)
            .ok_or_else(|| RuntimeError::review("shared daily improvement budget exhausted"))?;
        Ok(vec![
            update(attempt_key, revision, &json!({"agent_id": id, "count": count + 1}))?,
            update(spend_key, spend_revision, &json!({"spent_microunits": reserved, "limit_microunits": ceiling}))?,
        ])
    }
}

fn check_cases(goals: &StepGoalsInput) -> Result<(), RuntimeError> {
    if goals.limits.max_input_bytes < INPUT_BYTES as u32 {
        return Err(refused("step input limit cannot accommodate the five-buffer ABI"));
    }
    if goals.public_cases.is_empty() || goals.hidden_cases.is_empty() {
        return Err(refused("both public and hidden rules are required"));
    }
    for case in goals.public_cases.iter().chain(&goals.hidden_cases) {
        let inputs = step_case_inputs(case).map_err(|_| refused("invalid owner case input"))?;
        let expected = improvement::unpack(&case.output_hex, OUTPUT_BYTES)
            .map_err(|_| refused("invalid owner case output"))?;
        let valid = StepState::decode(&inputs.state).is_ok()
            && StepMessage::decode(&inputs.message).is_ok()
            && step::StepFacts::decode(&inputs.facts).is_ok()
            && (expected.len() == step::OUT_ACTIONS_BYTES || expected.len() == OUTPUT_BYTES);
        if !valid { return Err(refused("owner case does not match the step ABI")); }
    }
    Ok(())
}

impl AgentController<'_> {
    pub(super) async fn store_step_goals(
        &self, ctx: &BackendContext<'_>, scope: &StateScope, mut goals: StepGoalsInput,
    ) -> Result<BackendOutcome, RuntimeError> {
        let id = goals.agent_id.clone().ok_or_else(|| refused("step goals require an agent"))?;
        validate_identifier("agent", &id, MAX_AGENT_ID_BYTES).map_err(RuntimeError::before_effect)?;
        self.ensure_builtins_if_agent(ctx.operation, &id)?;
        let Some(mut agent) = self.load_agent(scope, &id)? else {
            return Ok(outcome(ctx, serde_json::to_value(AgentOutput::not_found("agent not found"))?));
        };
        // A custom contract cannot silently inherit the generic step's cases.
        // Generate the paired standard sets only on an explicit owner call.
        if id != SEARCH && goals.public_cases.is_empty() && goals.hidden_cases.is_empty() {
            (goals.public_cases, goals.hidden_cases) = ctx.await_mounted_callback(async {
                Ok::<_, RuntimeError>((standard_cases(false).await?, standard_cases(true).await?))
            }).await??;
        }
        check_cases(&goals)?;
        let intent = sha256_hex(goals.intent.as_bytes());
        let public = digest(&goals.public_cases)?;
        let hidden = digest(&goals.hidden_cases)?;
        for (supplied, actual) in [
            (&mut goals.intent_digest, intent),
            (&mut goals.public_cases_digest, public),
            (&mut goals.hidden_cases_digest, hidden),
        ] {
            if supplied.as_ref().is_some_and(|pin| pin != &actual) {
                return Err(refused("owner intent or case digest mismatch"));
            }
            *supplied = Some(actual);
        }
        let hidden_cases = std::mem::take(&mut goals.hidden_cases);
        let fingerprint = digest(&goals)?;
        let goal_key = format!("step_goals:{id}");
        let hidden_key = format!("step_hidden:{id}");
        let goal_revision = self.step_record(&goal_key)?.map(|r| r.revision);
        let hidden_revision = self.step_record(&hidden_key)?.map(|r| r.revision);
        let owner = ctx.operation.operation_id();
        self.commit_steps(ctx, vec![
            update(goal_key, goal_revision, &json!({"owner": owner, "goals": goals, "digest": fingerprint}))?,
            update(hidden_key, hidden_revision, &json!({"owner": owner, "cases": hidden_cases}))?,
        ])?;
        // Never publish the cases in AgentRecord. The operation must have its
        // successful terminal proof before any improvement may use them.
        agent.step_goals = Some(json!({"digest": fingerprint, "goals": {"intent": goals.intent}}));
        let view = self.agent_view(scope, &agent)?;
        Ok(outcome(ctx, serde_json::to_value(AgentOutput::available(view, agent.revision))?))
    }

    fn approved_goals(&self, id: &str) -> Result<Goals, RuntimeError> {
        let denied = || RuntimeError::review("owner goals or their proof are absent or inconsistent");
        let record = self.step_record(&format!("step_goals:{id}"))?.ok_or_else(denied)?;
        let owner = record.value["owner"].as_str().ok_or_else(denied)?;
        if !self.core().agent_owner_approved(owner, "set_step_goals").map_err(RuntimeError::before_effect)? {
            return Err(denied());
        }
        let mut goals: StepGoalsInput = parse(&record.value["goals"])?;
        goals.validate().map_err(RuntimeError::before_effect)?;
        let fingerprint = digest(&goals)?;
        let hidden = self.step_record(&format!("step_hidden:{id}"))?.ok_or_else(denied)?;
        if goals.agent_id.as_deref() != Some(id)
            || record.value["digest"] != fingerprint || hidden.value["owner"] != owner
            || !goals.hidden_cases.is_empty() || goals.public_cases.is_empty()
            || goals.intent_digest.as_deref() != Some(sha256_hex(goals.intent.as_bytes()).as_str())
            || goals.public_cases_digest.as_deref() != Some(digest(&goals.public_cases)?.as_str())
        {
            return Err(denied());
        }
        goals.hidden_cases = parse(&hidden.value["cases"])?;
        if goals.hidden_cases.is_empty()
            || goals.hidden_cases_digest.as_deref() != Some(digest(&goals.hidden_cases)?.as_str())
        {
            return Err(denied());
        }
        Ok(Goals { value: goals, revision: record.revision, owner: owner.to_owned(), digest: fingerprint })
    }

    pub(super) async fn improve_if_due(
        &self, ctx: &BackendContext<'_>, id: &str, workstack: &WorkstackRecord,
    ) -> Result<(), RuntimeError> {
        let scope = private_scope(ctx);
        let (progress, _) = self.step_progress(&scope, id)?;
        if progress.due.is_none() || progress.watch_estimate.is_some() { return Ok(()); }
        let Some(agent) = self.load_agent(&scope, id)? else { return Ok(()); };
        if agent.status != AgentStatus::Active || agent.held_version.is_some() || agent.step_goals.is_none() {
            return Ok(());
        }
        self.attempt_improvement(ctx, &agent, workstack).await.map(|_| ())
    }

    pub(super) async fn improve_step(
        &self, ctx: &BackendContext<'_>, agent: &AgentRecord, workstack: &WorkstackRecord,
    ) -> Result<EffectOutcome, RuntimeError> {
        self.attempt_improvement(ctx, agent, workstack).await?
            .ok_or_else(|| RuntimeError::denied("step improvement not eligible; current version retained"))
    }

    async fn attempt_improvement(
        &self, ctx: &BackendContext<'_>, agent: &AgentRecord, workstack: &WorkstackRecord,
    ) -> Result<Option<EffectOutcome>, RuntimeError> {
        let id = &agent.agent_id;
        let scope = private_scope(ctx);
        let approved = self.approved_goals(id)?;
        let goals = &approved.value;
        let binding = self.step_binding(id)?;
        let (mut progress, revision) = self.step_progress(&scope, id)?;
        if agent.status != AgentStatus::Active || agent.held_version.is_some() || binding.pin.held
            || progress.watch_estimate.is_some() || progress.due.is_none()
            || agent.pinned_step() != Some(binding.pin.digest.as_str())
            || progress.digest != binding.pin.digest || !workstack.intent.read_only
        {
            return Err(RuntimeError::review("no eligible read-only improvement is due"));
        }
        let history = self.step_recordings(id, &binding.pin.digest)?;
        if !work_objective(&goals.measures) {
            return self.not_eligible(ctx, id, &binding.pin.digest, &history,
                "no unambiguous owner selection of work_per_finished_request; no monetary metering");
        }
        if let Some(reason) = history.missing() {
            return self.not_eligible(ctx, id, &binding.pin.digest, &history, reason);
        }
        if goals.limits.max_spend_microunits == 0 || goals.limits.max_attempts_per_day == 0 {
            return self.not_eligible(ctx, id, &binding.pin.digest, &history, "no improvement budget");
        }
        let current = runtime_step::load_admitted_step(self.runtime, &binding.pin.digest)?;
        let role = CanonicalExecutorRole::Builder;
        let executor = crate::runtime_execution_delegation::resolve_role_binding(self.runtime, ctx.caller, role).await?;
        executor.role.permits_intent(&ctx.caller.principal_id, &workstack.intent, now_ms())
            .map_err(RuntimeError::before_effect)?;
        let inference = executor.role.inference.as_ref()
            .ok_or_else(|| RuntimeError::review("approved builder inference binding is absent"))?;
        let budget = &workstack.budget;
        budget.validate(now_ms()).map_err(RuntimeError::before_effect)?;
        if inference.profile.provider_reference != "xai.grok_47" || inference.profile.model != "grok-4.7"
            || inference.spend_quote_microunits > budget.max_cost_microunits
            || inference.token_quote > budget.max_output_tokens || !executor.role.disclose_result
        {
            return self.not_eligible(ctx, id, &binding.pin.digest, &history,
                "approved subscription route or improvement budget unavailable");
        }
        // Never use activity detail, prompts, researcher notes or original
        // workstack material as a substitute for recorded step evidence.
        let failures: Vec<_> = history.rows.iter().rev()
            .filter(|r| !matches!(r.turn, None | Some(Turn::Finished | Turn::Open { past_deadline: false })))
            .take(8).map(|r| json!({"input": r.input, "outcome": r.turn, "work": r.work})).collect();
        let last = self.step_record(&format!("step_gate:{id}"))?;
        let prompt = json!({
            "task": "Improve this isolated x86-64 Zerolang step. rdi=out_state, rsi=out_actions, rdx=state, rcx=message, r8=facts, eax=status. No system calls, only the contract buffers. Inputs and outputs are packed z<length>;offset:hex. Reply with the complete routine in one fenced hex block.",
            "why_now": progress.due, "contract": runtime_step::STEP_CONTRACT,
            "intent": goals.intent, "measures": goals.measures, "public_cases": goals.public_cases,
            "recorded_failures": failures, "measured_results": progress.results,
            "work_unit": work_unit(id), "committed_work": progress.committed_work,
            "measured_finishes": progress.measured_finishes,
            "previous_gate": last.as_ref().map(|r| &r.value["steps_run"]),
            "sequence_observations": if id == SEARCH { None } else { self.sequence_observations(ctx, agent, workstack)? },
            "current_routine": current.source_hex,
        }).to_string();
        let capacity = budget.max_context_bytes - budget.reserved_output_bytes - budget.reserved_tool_bytes;
        if prompt.len() as u64 > capacity.min(u64::from(goals.limits.max_input_bytes)) {
            return self.not_eligible(ctx, id, &binding.pin.digest, &history, "read-only prompt exceeds budget");
        }
        let mut updates = match self.attempt_updates(id, &goals.limits, inference.spend_quote_microunits) {
            Ok(updates) => updates,
            Err(error) if error.is_review() => {
                return self.not_eligible(ctx, id, &binding.pin.digest, &history, error.message());
            }
            Err(error) => return Err(error),
        };
        progress.attempted();
        updates.push(update(format!("step_progress:{id}"), revision, &progress)?);
        self.commit_steps(ctx, updates)?;
        let op = &inference.operation;
        let (result, receipt) = self.call_via_fuse_as_pinned(
            ctx, id, &agent.role, role, workstack, &op.plugin_id, &op.method,
            thinking_arguments(inference, &prompt), Some(executor.revision),
        ).await?;
        if !receipt.success || receipt.result != result || !domain_succeeded(&result) {
            return Err(RuntimeError::review("builder did not return a successful improvement receipt"));
        }
        // A missing/malformed answer consumes the reserved attempt too. Send
        // it to intake as a refusal; do not attach model prose to the ledger.
        let source_hex = result["text"].as_str().or_else(|| result["content"].as_str())
            .and_then(improvement::candidate_source).unwrap_or_default();
        let input = StepVersionInput {
            agent_id: id.clone(), base_digest: Some(binding.pin.digest), source_hex,
            intent_digest: goals.intent_digest.clone(), public_cases_digest: goals.public_cases_digest.clone(),
            hidden_cases_digest: goals.hidden_cases_digest.clone(),
        };
        let gate = self.gate_step(ctx, input, true, Some((approved.revision, agent.definition_version))).await?;
        Ok(Some(EffectOutcome {
            plugin_id: op.plugin_id.clone(), method: op.method.clone(), receipt: Some(receipt),
            result: gate.result, answer: None,
        }))
    }
}

/// The stage is implicit in this fixed list: rejection never executes or
/// claims success for any later stage.
const STAGES: [&str; 10] = [
    "intake", "fmt_lint", "contract", "public_cases", "hidden_cases",
    "replay", "seeded_buffers", "coverage", "prove", "compare",
];

struct Refusal {
    detail: String,
    bad_bytes: bool,
}

impl Refusal {
    fn invalid(reason: impl Into<String>) -> Self {
        Self { detail: reason.into(), bad_bytes: true }
    }
    fn unavailable(reason: impl Into<String>) -> Self {
        Self { detail: reason.into(), bad_bytes: false }
    }
    fn guest(error: RuntimeError) -> Self {
        if improvement::is_step_fault(error.message()) {
            Self::invalid("isolated step fault, timeout or unsupported status")
        } else {
            Self::unavailable("isolated launcher unavailable")
        }
    }
}

type Verdict<T> = Result<T, Refusal>;

fn stage(steps: &mut Vec<GateStepResult>, passed: bool, detail: impl Into<String>) {
    let index = steps.len();
    let digests = match index {
        1 | 2 => vec![runtime_step::ZERO_SHA256.to_owned()],
        3..=7 => vec![runtime_step::GUEST_EXEC_SHA256.to_owned()],
        _ => Vec::new(),
    };
    steps.push(GateStepResult {
        step: (index + 1) as u8, name: STAGES[index].into(), passed, detail: detail.into(), digests,
    });
}

/// Matching deliberately ignores encoded timestamps, budgets and opaque
/// private bindings. It uses only the same message class and offered action
/// kinds. Search source codes, unlike per-call handles, are stable.
#[derive(PartialEq, Eq)]
struct Decision {
    kind: u16,
    flags: u16,
    status: u16,
    actions: Vec<(u16, u32, u32)>,
}

struct Observed {
    baseline: Decision,
    proposed: Decision,
    turn: Turn,
    work: u64,
}

struct Gate<'a> {
    search: bool,
    timeout: u64,
    launcher: StepLauncher,
    candidate: &'a [u8],
    instructions: BTreeSet<u64>,
}

impl Gate<'_> {
    fn validate(
        &self, input: &StepInputs, status: u16, output: &[u8],
    ) -> Verdict<Decision> {
        let message = StepMessage::decode(&input.message)
            .map_err(|_| Refusal::unavailable("invalid recorded message"))?;
        let facts = step::StepFacts::decode(&input.facts)
            .map_err(|_| Refusal::unavailable("invalid recorded facts"))?;
        let (state, actions) = StepInputs::decode_outputs(output)
            .map_err(|_| Refusal::invalid("incomplete step output"))?;
        let mut decision = Decision {
            kind: message.kind_code, flags: message.flags, status, actions: Vec::new(),
        };
        if self.search {
            if status != STATUS_DONE { return Err(Refusal::invalid("search status refused")); }
            let actions = step::decode_actions(&actions)
                .map_err(|_| Refusal::invalid("malformed search decision"))?;
            let choices = crate::runtime_search::replay_choices(&actions, &facts)
                .map_err(|_| Refusal::invalid("unoffered search choice"))?;
            for index in choices {
                decision.actions.push((AgentActionKind::Call.code(), facts.entries[index].depth, 0));
            }
        } else {
            let ordered = improvement::recorded_facts(facts);
            let policy = HostStepPolicy {
                improvement_allowed: true,
                split_merge_allowed: true,
                ..HostStepPolicy::default()
            };
            let answer = step::validate_answer(&state, &actions, &ordered, &policy)
                .map_err(|_| Refusal::invalid("answer refused by the host"))?;
            for action in &answer.actions {
                if action.kind == AgentActionKind::Call && action.secondary != 0
                    || answer.actions.len() > 1 && matches!(action.kind,
                        AgentActionKind::Call | AgentActionKind::Run | AgentActionKind::Think
                        | AgentActionKind::Improve | AgentActionKind::Review)
                {
                    return Err(Refusal::invalid("ambiguous effect or unbound operation"));
                }
                let target = ordered.entry(action.target)
                    .map_or(0, |f| u32::from(f.kind) << 16 | u32::from(f.flags));
                decision.actions.push((action.kind.code(), target, action.code));
            }
        }
        Ok(decision)
    }

    async fn decide(&self, bytes: &[u8], input: &StepInputs) -> Verdict<Decision> {
        let (status, output) = self.launcher.run(bytes, input, Some(self.timeout)).await
            .map_err(Refusal::guest)?;
        self.validate(input, status, &output)
    }

    async fn check_step_cases(&self, cases: &[StepCase], hidden: bool) -> Verdict<()> {
        if cases.is_empty() { return Err(Refusal::unavailable("required cases absent")); }
        for (index, case) in cases.iter().enumerate() {
            let input = step_case_inputs(case).map_err(|_| Refusal::unavailable("invalid owner case"))?;
            let expected = improvement::unpack(&case.output_hex, OUTPUT_BYTES)
                .map_err(|_| Refusal::unavailable("invalid owner expectation"))?;
            let (status, output) = self.launcher.run(self.candidate, &input, Some(self.timeout)).await
                .map_err(Refusal::guest)?;
            let (state, actions) = StepInputs::decode_outputs(&output)
                .map_err(|_| Refusal::invalid("incomplete case output"))?;
            let matches = match expected.len() {
                step::OUT_ACTIONS_BYTES => expected == actions,
                OUTPUT_BYTES => expected[..step::STATE_BYTES] == state && expected[step::STATE_BYTES..] == actions,
                _ => false,
            };
            if status != STATUS_DONE || !matches || self.validate(&input, status, &output).is_err() {
                return Err(Refusal::invalid(if hidden {
                    "hidden rule failed".to_owned()
                } else {
                    format!("public case {index} failed")
                }));
            }
        }
        Ok(())
    }

    async fn replay(&self, current: &[u8], records: &[Recording]) -> Verdict<(ReplayScore, ReplayScore)> {
        let mut samples = Vec::with_capacity(records.len());
        for row in records {
            let input = decode_recording(row)?;
            let baseline = self.decide(current, &input).await
                .map_err(|_| Refusal::unavailable("current step could not replay the recording"))?;
            let proposed = self.decide(self.candidate, &input).await?;
            if !baseline.actions.is_empty() && proposed.actions.is_empty()
                || row.turn == Some(Turn::Finished) && proposed.status != STATUS_DONE
            {
                return Err(Refusal::invalid("candidate lost a recorded request"));
            }
            if let (Some(turn), Some(work)) = (row.turn, row.work) {
                samples.push(Observed { baseline, proposed, turn, work: work.count });
            } else if baseline != proposed {
                return Err(Refusal::unavailable("changed decision has no attributable settled work"));
            }
        }
        let mut candidate = ReplayScore::default();
        let mut previous = ReplayScore::default();
        for row in &samples {
            let actual = (row.turn, row.work);
            previous.estimate(std::iter::once(actual)).map_err(Refusal::unavailable)?;
            if row.baseline == row.proposed {
                candidate.estimate(std::iter::once(actual)).map_err(Refusal::unavailable)?;
            } else {
                let matches = samples.iter().filter(|other| other.baseline == row.proposed);
                if row.turn == Turn::Finished && matches.clone().any(|r| r.turn != Turn::Finished) {
                    return Err(Refusal::invalid("changed decision could lose a finished request"));
                }
                candidate.estimate(matches.map(|other| (other.turn, other.work)))
                    .map_err(Refusal::unavailable)?;
            }
        }
        Ok((candidate, previous))
    }

    async fn seeded_buffers(&self, records: &[Recording]) -> Verdict<BTreeSet<u64>> {
        let mut seed = 0x9e3779b97f4a7c15u64;
        let mut hits = BTreeSet::new();
        for row in records.iter().take(4) {
            let mut input = decode_recording(row)?;
            // Randomise numeric state without corrupting reserved bytes or
            // changing the offer table to something the host cannot make.
            for byte in &mut input.state[step::STATE_HEADER_BYTES..] {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                *byte = (seed >> 32) as u8;
            }
            let (status, output, offsets) = self.launcher.run_covered(self.candidate, &input, Some(self.timeout))
                .await.map_err(Refusal::guest)?;
            self.validate(&input, status, &output)?;
            hits.extend(offsets);
            input.state[..2].copy_from_slice(&u16::MAX.to_le_bytes());
            match self.launcher.run(self.candidate, &input, Some(self.timeout)).await {
                Err(error) if error.message().contains("step reported state form unknown") => {}
                Err(error) => return Err(Refusal::guest(error)),
                Ok((step::STATUS_STATE_FORM_UNKNOWN, _)) => {}
                Ok(_) => return Err(Refusal::invalid("broken state did not return status 2")),
            }
        }
        Ok(hits)
    }

    async fn score(
        &self, current: &[u8], records: &[Recording], goals: &StepGoalsInput,
        steps: &mut Vec<GateStepResult>,
    ) -> Verdict<ReplayScore> {
        let (candidate, previous) = self.replay(current, records).await?;
        stage(steps, true, format!("{} paired measured steps; estimate only", candidate.steps));
        let hits = self.seeded_buffers(records).await?;
        stage(steps, true, "seeded inputs accepted; broken state returned status 2");
        if hits.is_empty() || !hits.is_subset(&self.instructions) {
            return Err(Refusal::unavailable("guest coverage absent or outside verified instructions"));
        }
        let total = self.instructions.len();
        let coverage = format!("guest covered {}/{total} verified instructions", hits.len());
        let mut supplied = false;
        for measure in &goals.measures {
            let lower = measure.to_ascii_lowercase();
            if !lower.contains("coverage") { continue; }
            let threshold = improvement::coverage_threshold(&lower, total)
                .ok_or_else(|| Refusal::unavailable("coverage requires coverage >= N% or coverage_hits >= N"))?;
            if hits.len() < threshold {
                return Err(Refusal::invalid(format!("{coverage}; owner requires {threshold}")));
            }
            supplied = true;
        }
        if !supplied && goals.intent.to_ascii_lowercase().contains("coverage") {
            return Err(Refusal::unavailable("coverage was requested without a measured threshold"));
        }
        stage(steps, true, coverage);
        let proof = goals.measures.iter().chain(std::iter::once(&goals.intent)).any(|s| {
            let lower = s.to_ascii_lowercase();
            lower.split(|c: char| !c.is_ascii_alphanumeric())
                .any(|word| matches!(word, "property" | "properties" | "proof" | "proofs" | "prove" | "smt" | "solver"))
        });
        if proof { return Err(Refusal::unavailable("proof not run: no pinned solver")); }
        stage(steps, true, "no property requested; proof not run");
        let detail = improvement::compare(&candidate, &previous).map_err(Refusal::invalid)?;
        stage(steps, true, detail);
        Ok(candidate)
    }
}

fn decode_recording(row: &Recording) -> Verdict<StepInputs> {
    let bytes = improvement::unpack(&row.input, INPUT_BYTES)
        .map_err(|_| Refusal::unavailable("invalid recording"))?;
    split_step_inputs(&bytes).map_err(|_| Refusal::unavailable("invalid recording"))
}

struct Admission {
    definition: u64,
    binding: Binding,
    goals: Goals,
    bytes: Vec<u8>,
}

struct Promotion {
    score: ReplayScore,
    base: Option<BasePromotion>,
}

struct BasePromotion {
    previous: String,
    revision: Option<u64>,
    /// Each peer was measured separately. Recheck all observations used in
    /// the decision before exposing a new default to other agents.
    peers: Vec<(String, Option<u64>, Option<u64>, ReplayScore)>,
    steps: Vec<GateStepResult>,
}

fn tool_refusal(reason: String) -> Refusal {
    if reason.starts_with("zero fmt/lint refused candidate:") || reason.starts_with("zero gate refused candidate:") {
        Refusal::invalid(clip(&reason, 1024))
    } else {
        Refusal::unavailable("pinned toolchain could not complete its check")
    }
}

impl AgentController<'_> {
    fn intake(
        &self, ctx: &BackendContext<'_>, input: &StepVersionInput, candidate: &mut String,
        reserved: Option<(u64, u64)>, charges: &mut Vec<OrchestrationRecordUpdate>,
    ) -> Verdict<Admission> {
        let id = &input.agent_id;
        let unavailable = |_| Refusal::unavailable("step binding unavailable");
        let agent = self.load_agent(&private_scope(ctx), id).map_err(unavailable)?
            .ok_or_else(|| Refusal::unavailable("agent not found"))?;
        let binding = self.step_binding(id).map_err(unavailable)?;
        let progress = self.step_progress(&private_scope(ctx), id).map_err(unavailable)?.0;
        if agent.status != AgentStatus::Active || agent.held_version.is_some() || binding.pin.held
            || progress.watch_estimate.is_some()
        {
            return Err(Refusal::unavailable("step is held, unavailable or still being watched"));
        }
        let goals = self.approved_goals(id).map_err(|_| Refusal::unavailable("owner goals or proof unavailable"))?;
        if !work_objective(&goals.value.measures) {
            return Err(Refusal::unavailable("owner objective unsupported, mixed or unmetered"));
        }
        if reserved.is_none() {
            *charges = self.attempt_updates(id, &goals.value.limits, 0)
                .map_err(|_| Refusal::unavailable("improvement budget or daily attempt limit reached"))?;
        }
        input.validate().map_err(|_| Refusal::unavailable("invalid source or digest"))?;
        let (bytes, hash) = step::step_source_digest(&input.source_hex)
            .map_err(|_| Refusal::unavailable("malformed or empty step source"))?;
        *candidate = hash;
        let current = &binding.pin.digest;
        if input.base_digest.as_ref() != Some(current) || candidate.as_str() == current
            || self.step_record(&failed_key(id, candidate)).map_err(unavailable)?.is_some()
        {
            return Err(Refusal::unavailable("stale base, identical or previously refused bytes"));
        }
        if reserved.is_some_and(|pin| pin != (goals.revision, agent.definition_version))
            || input.intent_digest != goals.value.intent_digest
            || input.public_cases_digest != goals.value.public_cases_digest
            || input.hidden_cases_digest != goals.value.hidden_cases_digest
            || input.source_hex.len() > goals.value.limits.max_input_bytes as usize
        {
            return Err(Refusal::unavailable("owner pins, input bound or active definition changed"));
        }
        Ok(Admission { definition: agent.definition_version, binding, goals, bytes })
    }

    /// The eval runs with no Runtime execution lock held. It sees only numeric
    /// recordings, pinned bytes, and owner-approved test data. No effects.
    async fn evaluate_step(
        &self, input: &StepVersionInput, admission: &Admission, submit: bool, steps: &mut Vec<GateStepResult>,
    ) -> Verdict<Promotion> {
        runtime_step::verify_format_and_lint(&input.source_hex).await.map_err(tool_refusal)?;
        stage(steps, true, "pinned zero fmt --check and lint accepted");
        let instructions: BTreeSet<_> = runtime_step::verified_step_offsets(&input.source_hex)
            .await.map_err(tool_refusal)?.into_iter().collect();
        if instructions.is_empty() || instructions.last().is_some_and(|n| *n >= admission.bytes.len() as u64) {
            return Err(Refusal::unavailable("missing or invalid verified instruction map"));
        }
        stage(steps, true, "fixed five-buffer contract and instruction boundaries verified");
        let id = &input.agent_id;
        let goals = &admission.goals.value;
        let gate = Gate {
            search: id == SEARCH, timeout: u64::from(goals.limits.timeout_ms),
            launcher: StepLauncher::default(), candidate: &admission.bytes, instructions,
        };
        gate.check_step_cases(&goals.public_cases, false).await?;
        runtime_step::verify_catalog_cases(&input.source_hex, &goals.public_cases).await
            .map_err(|_| Refusal::unavailable("public catalog did not verify every case"))?;
        stage(steps, true, "public catalog verified; guest outputs and action policy matched");
        gate.check_step_cases(&goals.hidden_cases, true).await?;
        runtime_step::verify_catalog_cases(&input.source_hex, &goals.hidden_cases).await
            .map_err(|_| Refusal::unavailable("hidden catalog did not verify every rule"))?;
        stage(steps, true, "hidden catalog and host rules passed");
        let pin = &admission.binding.pin;
        let records = self.step_recordings(id, &pin.digest)
            .map_err(|_| Refusal::unavailable("recordings unavailable"))?;
        let current = runtime_step::load_admitted_step(self.runtime, &pin.digest)
            .map_err(|_| Refusal::unavailable("current version unavailable"))?;
        if let Some(reason) = records.missing() { return Err(Refusal::unavailable(reason)); }
        let score = gate.score(&current.bytes, &records.rows, goals, steps).await?;
        let base = if submit && !gate.search {
            self.offer_base(input, &gate, goals, &steps[..5]).await
        } else { None };
        Ok(Promotion { score, base })
    }

    /// No averaging away one specialist's regression. Every established
    /// follower must have comparable evidence and pass stages 6–10 itself.
    async fn offer_base(
        &self, input: &StepVersionInput, gate: &Gate<'_>, goals: &StepGoalsInput, passed: &[GateStepResult],
    ) -> Option<BasePromotion> {
        let base = self.step_record(BASE).ok()?;
        let revision = base.as_ref().map(|r| r.revision);
        let version = match &base {
            Some(record) => record.value["digest"].as_str()?,
            None => runtime_step::BASE_STEP_DIGEST,
        };
        let current = runtime_step::load_admitted_step(self.runtime, version).ok()?;
        if current.bytes == gate.candidate { return None; }
        let candidate_digest = sha256_hex(gate.candidate);
        let mut after = None;
        let mut peers = Vec::new();
        let mut steps = Vec::new();
        loop {
            let page = self.core().agent_shared_list("agent:", after.as_deref(), 256).ok()?;
            if page.is_empty() { break; }
            let last = page.len() < 256;
            after = page.last().map(|(key, _)| key.clone());
            for (_, record) in page {
                let agent: AgentRecord = serde_json::from_value(record.value).ok()?;
                let id = agent.agent_id;
                if id == input.agent_id || id == SEARCH || agent.status != AgentStatus::Active || agent.held_version.is_some() {
                    continue;
                }
                let binding = self.step_binding(&id).ok()?;
                if !binding.pin.follows_base || binding.pin.held { continue; }
                if binding.pin.digest != version { return None; }
                if self.step_record(&failed_key(&id, &candidate_digest)).ok()?.is_some() {
                    return None;
                }
                let progress = self.step_record(&format!("step_progress:{id}")).ok()?;
                let rows = self.step_recordings(&id, version).ok()?;
                if rows.rows.is_empty() && rows.stale == 0 && progress.is_none() { continue; }
                if rows.missing().is_some() { return None; }
                let approved = self.step_record(&format!("step_goals:{id}")).ok()?;
                let own = if approved.is_some() { Some(self.approved_goals(&id).ok()?) } else { None };
                let rules = own.as_ref().map_or(goals, |g| &g.value);
                if own.is_some() {
                    if !work_objective(&rules.measures) || u64::from(rules.limits.timeout_ms) < gate.timeout
                        || input.source_hex.len() > rules.limits.max_input_bytes as usize
                    {
                        return None;
                    }
                    runtime_step::verify_catalog_cases(&input.source_hex, &rules.public_cases).await.ok()?;
                    gate.check_step_cases(&rules.public_cases, false).await.ok()?;
                    gate.check_step_cases(&rules.hidden_cases, true).await.ok()?;
                    runtime_step::verify_catalog_cases(&input.source_hex, &rules.hidden_cases).await.ok()?;
                }
                let mut peer_steps = passed.to_vec();
                let score = gate.score(&current.bytes, &rows.rows, rules, &mut peer_steps).await.ok()?;
                if steps.is_empty() { steps.extend(peer_steps.into_iter().skip(5)); }
                peers.push((id, progress.map(|r| r.revision), approved.map(|r| r.revision), score));
            }
            if last { break; }
        }
        (!peers.is_empty()).then_some(BasePromotion { previous: version.into(), revision, peers, steps })
    }

    fn promotion_updates(
        &self, ctx: &BackendContext<'_>, input: &StepVersionInput, admission: &Admission,
        promotion: Promotion, output: &StepGateOutput, updates: &mut Vec<OrchestrationRecordUpdate>,
    ) -> Result<bool, RuntimeError> {
        let id = &input.agent_id;
        let version = &output.candidate_digest;
        let scope = private_scope(ctx);
        let Some(record) = self.load_agent_record_envelope(&scope, id)? else { return Ok(false); };
        let mut agent: AgentRecord = serde_json::from_value(record.value)?;
        let binding = self.step_binding(id)?;
        let approved = self.approved_goals(id)?;
        let (mut progress, revision) = self.step_progress(&scope, id)?;
        if agent.status != AgentStatus::Active || agent.held_version.is_some()
            || agent.definition_version != admission.definition
            || binding.pin.held || binding.pin.digest != admission.binding.pin.digest
            || binding.revision != admission.binding.revision || binding.base_revision != admission.binding.base_revision
            || approved.revision != admission.goals.revision || approved.owner != admission.goals.owner
            || approved.digest != admission.goals.digest || progress.watch_estimate.is_some()
        {
            return Ok(false);
        }
        let previous = binding.pin.digest;
        let mut base_updates = Vec::new();
        if let Some(base) = &promotion.base {
            for (peer, progress_revision, goal_revision, estimate) in &base.peers {
                let pin = self.step_binding(peer)?.pin;
                let (mut history, known) = self.step_progress(&scope, peer)?;
                if known != *progress_revision || history.watch_estimate.is_some()
                    || self.step_record(&format!("step_goals:{peer}"))?.map(|r| r.revision) != *goal_revision
                    || !pin.follows_base || pin.held || pin.digest != base.previous
                {
                    base_updates.clear();
                    break;
                }
                history.start_watch(version, *estimate);
                base_updates.push(update(format!("step_progress:{peer}"), known, &history)?);
            }
        }
        let shared = !base_updates.is_empty();
        let mut pin = Pin {
            digest: version.clone(), previous: Some(previous.clone()), held: false,
            follows_base: false, estimate: Some(promotion.score),
        };
        if shared && let Some(base) = &promotion.base {
            let shared_pin = Pin {
                digest: version.clone(), previous: Some(base.previous.clone()), held: false,
                follows_base: true, estimate: Some(promotion.score),
            };
            pin.follows_base = base.previous == previous;
            base_updates.push(update(BASE.into(), base.revision, &shared_pin)?);
            updates.extend(base_updates);
        }
        updates.push(update(format!("step_pin:{id}"), binding.revision, &pin)?);
        if self.step_record(&step_key(version))?.is_none() {
            updates.push(update(step_key(version), None, &json!({
                "agent_id": id, "digest": version, "source_hex": input.source_hex, "gate_passed": true,
                "form_version": step::STEP_FORM_VERSION, "run_id": ctx.operation_id,
                "gate_steps_run": output.steps_run, "replaced": previous, "created_at_unix_ms": now_ms(),
                "replay": {"estimate": true, "score": promotion.score,
                    "objective": "work_per_finished_request", "work_unit": work_unit(id)},
                "base_promoted": shared, "base_replay": promotion.base.filter(|_| shared).map(|b| b.steps),
            }))?);
        } else {
            runtime_step::load_admitted_step(self.runtime, version)?;
        }
        progress.start_watch(version, promotion.score);
        updates.push(update(format!("step_progress:{id}"), revision, &progress)?);
        agent.previous_step_digest = Some(previous);
        agent.step_digest = Some(version.clone());
        agent.revision = record.revision.checked_add(1).ok_or_else(|| refused("agent revision exhausted"))?;
        agent.updated_at_unix_ms = now_ms();
        agent.validate().map_err(RuntimeError::before_effect)?;
        updates.push(update(agent_key(id), Some(record.revision), &agent)?);
        Ok(true)
    }

    pub(super) async fn gate_step(
        &self, ctx: &BackendContext<'_>, input: StepVersionInput, submit: bool, reserved: Option<(u64, u64)>,
    ) -> Result<BackendOutcome, RuntimeError> {
        let id = &input.agent_id;
        validate_identifier("agent", id, MAX_AGENT_ID_BYTES).map_err(RuntimeError::before_effect)?;
        let key = format!("step_gate:{id}");
        let last = self.step_record(&key)?;
        if last.as_ref().is_some_and(|r| r.value["status"] == "evaluating"
            && r.value["until"].as_i64().is_some_and(|until| until > now_ms()))
        {
            return Err(RuntimeError::review("step evaluation already in progress"));
        }
        let mut revision = last.map(|r| r.revision);
        let mut output = StepGateOutput {
            agent_id: id.clone(), base_digest: input.base_digest.clone(), candidate_digest: String::new(),
            passed: false, steps_run: Vec::with_capacity(STAGES.len()), first_failure: None,
            outcome: Some(MethodOutcome::Refused), reason: None,
        };
        let mut updates = Vec::new();
        let verdict = async {
            let admission = self.intake(ctx, &input, &mut output.candidate_digest, reserved, &mut updates)?;
            let mut reservations = std::mem::take(&mut updates);
            // A stalled evaluator loses its lease; the old CAS token still
            // prevents its delayed result replacing a newer decision.
            let until = now_ms().saturating_add(600_000);
            reservations.push(update(key.clone(), revision, &json!({
                "agent_id": id, "run_id": ctx.operation_id, "status": "evaluating", "until": until,
                "base_digest": input.base_digest, "candidate_digest": output.candidate_digest, "submit": submit,
            })).map_err(|_| Refusal::unavailable("submission could not be encoded"))?);
            self.commit_steps(ctx, reservations).map_err(|_| Refusal::unavailable("submission could not be committed"))?;
            revision = Some(revision.unwrap_or(0).checked_add(1)
                .ok_or_else(|| Refusal::unavailable("step gate revision exhausted"))?);
            stage(&mut output.steps_run, true, "owner pins, attempt and base verified");
            let evaluated = ctx.await_mounted_callback(Box::pin(self.evaluate_step(
                &input, &admission, submit, &mut output.steps_run,
            ))).await.map_err(|_| Refusal::unavailable("gate ownership unavailable"))??;
            if submit {
                let published = self.promotion_updates(ctx, &input, &admission, evaluated, &output, &mut updates);
                if !matches!(published, Ok(true)) {
                    output.steps_run.pop();
                    updates.clear();
                    return Err(Refusal::unavailable("active definition, owner goals or binding changed before publication"));
                }
            }
            Ok::<_, Refusal>(())
        }.await;
        if let Err(failure) = verdict {
            if output.steps_run.len() == STAGES.len() { output.steps_run.pop(); }
            stage(&mut output.steps_run, false, failure.detail);
            output.first_failure = output.steps_run.last().cloned();
            if failure.bad_bytes {
                updates.push(update(failed_key(id, &output.candidate_digest), None, &json!({
                    "agent_id": id, "run_id": ctx.operation_id, "base_digest": input.base_digest,
                    "digest": output.candidate_digest, "first_failure": output.first_failure,
                }))?);
            }
        } else {
            output.passed = true;
            output.outcome = Some(MethodOutcome::Available);
        }
        let value = serde_json::to_value(&output)?;
        let mut ledger = value.clone();
        ledger["run_id"] = json!(ctx.operation_id);
        ledger["status"] = json!(if !output.passed { "refused" } else if submit { "published" } else { "checked" });
        updates.push(update(key, revision, &ledger)?);
        self.commit_steps(ctx, updates)?;
        Ok(outcome(ctx, value))
    }
}
