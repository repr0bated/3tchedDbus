//! A choice is a pure invocation. The private core owns goals, recordings,
//! immutable admitted bytes and the CAS that switches or restores the pointer.
use super::*;
use op_agents::recipes::lead::{ANSWER, CANDIDATES, ChoiceAttempt, FACTS};
use serde::{Deserialize, Serialize};

const CURRENT: &str = "lead_choice:current";
const GOALS: &str = "step_hidden:lead_choice";
const KEEPER: &str = "malkovich";
const RECORDINGS: &str = "choice_recording:root_steps_v1:";
const REPLAY_SCALE: u64 = 1_000_000;

/// A unit is one settled TurnFence transition in the requesting scope's
/// owner workstack. This includes other agents on that fence, not quotes,
/// token counts, reserved asks, or unaccounted external work.
#[derive(Clone, Copy, Default, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum WorkUnit {
    #[default]
    SettledRootFenceStepV1,
}

fn require_work_goal(goals: &StepGoalsInput) -> Result<(), RuntimeError> {
    if goals.agent_id.as_deref() != Some(CHOICE_ID) || !improvement::work_objective(&goals.measures) {
        return Err(refused("lead choice requires an explicit work_per_finished_request objective in settled root steps; monetary charges unavailable"));
    }
    Ok(())
}

#[derive(Default, Debug, Clone, Serialize, Deserialize)]
struct Measures {
    samples: u64,
    finished: u64,
    failed: u64,
    reviews: u64,
    returned: u64,
    unit: WorkUnit,
    steps: u64,
    incomplete: bool,
}

impl Measures {
    fn add(&mut self, observation: &Observation) {
        self.samples += 1;
        self.returned += u64::from(observation.returned);
        self.reviews += u64::from(observation.reviewed);
        let Some(steps) = observation.steps.filter(|n| *n > 0) else {
            self.incomplete = true;
            return;
        };
        match observation.lifecycle {
            WorkstackLifecycle::Satisfied => self.finished += 1,
            WorkstackLifecycle::Failed => self.failed += 1,
            _ => self.incomplete = true,
        }
        if let Some(total) = self.steps.checked_add(steps) {
            self.steps = total;
        } else {
            self.incomplete = true;
        }
    }

    /// Unchanged decisions get their exact observations. A changed decision
    /// uses only previously chosen matching agent/version/delegation pins
    /// under the same utility policy. The comparison is an estimate, never
    /// an observed result or evidence about the unchosen lead.
    fn estimate(&mut self, row: &Observation, index: usize, history: &[Observation]) -> Result<(), &'static str> {
        let mut sample = Self::default();
        if row.index == index {
            sample.add(row);
        } else {
            let pin = row.offered.get(index).ok_or("missing offered pin")?;
            for other in history {
                if other.policy == row.policy && other.offered.get(other.index) == Some(pin) {
                    sample.add(other);
                }
            }
        }
        if sample.samples == 0 || sample.incomplete { return Err("missing settled steps for a lead decision"); }
        let rate = |value: u64| value * REPLAY_SCALE / sample.samples;
        self.samples += REPLAY_SCALE;
        self.finished += rate(sample.finished);
        self.failed += rate(sample.failed);
        self.reviews += rate(sample.reviews);
        self.returned += rate(sample.returned);
        let work = sample.steps.checked_mul(REPLAY_SCALE).ok_or("replay work overflow")? / sample.samples;
        self.steps = self.steps.checked_add(work).ok_or("replay total overflow")?;
        Ok(())
    }

    fn hard_regression(&self, before: &Self, percent: u128) -> bool {
        [(self.failed, before.failed), (self.returned, before.returned), (self.reviews, before.reviews)]
            .into_iter().any(|(new, old)| u128::from(new) * u128::from(before.samples) * 100
                > u128::from(old) * u128::from(self.samples) * percent)
    }

    fn meets_work(&self, before: &Self, percent: u128) -> bool {
        !self.incomplete && !before.incomplete && self.finished > 0 && before.finished > 0
            && before.steps > 0 && u128::from(self.steps) * u128::from(before.finished) * 100
                <= u128::from(before.steps) * u128::from(self.finished) * percent
    }
}

#[derive(Serialize, Deserialize)]
struct Head {
    digest: String,
    previous: Option<String>,
    expected: Measures,
    observed: Measures,
    progress: StepProgress,
}

impl Default for Head {
    fn default() -> Self {
        Self { digest: DIGEST.into(), previous: None, expected: Measures::default(),
            observed: Measures::default(), progress: StepProgress::default() }
    }
}

#[derive(Serialize, Deserialize)]
struct Observation {
    table: String,
    unit: WorkUnit,
    steps: Option<u64>,
    reviewed: bool,
    policy: String,
    offered: Vec<String>,
    index: usize,
    lifecycle: WorkstackLifecycle,
    returned: bool,
    digest: String,
    at: i64,
}

fn update(key: &str, revision: Option<u64>, value: &impl Serialize) -> Result<OrchestrationRecordUpdate, RuntimeError> {
    Ok(OrchestrationRecordUpdate { key: key.into(), expected_revision: revision, value: serde_json::to_value(value)? })
}

fn failed_key(digest: &str) -> String { format!("step_failure:{CHOICE_ID}:{digest}") }
fn version_key(digest: &str) -> String { format!("step:{CHOICE_ID}:{digest}") }

async fn invoke(source: &str, digest: &str, table: &Table, timeout: u64) -> Result<(u64, Vec<u8>), RuntimeError> {
    let (facts, rows) = table.0.split_at(FACTS);
    runtime_step::run_pinned_leaf(source, digest, ANSWER, &[facts, rows], timeout).await
}

impl AgentController<'_> {
    fn choice_record(&self, key: &str) -> Result<Option<OrchestrationRecord>, RuntimeError> {
        self.core().agent_shared_get(key).map_err(RuntimeError::before_effect)
    }

    fn choice_commit(&self, ctx: &BackendContext<'_>, updates: Vec<OrchestrationRecordUpdate>) -> Result<(), RuntimeError> {
        self.core().agent_shared_cas_records(ctx.operation, updates).map_err(RuntimeError::before_effect)?;
        Ok(())
    }

    fn head(&self) -> Result<(Head, Option<u64>), RuntimeError> {
        match self.choice_record(CURRENT)? {
            Some(r) => Ok((parse(&r.value)?, Some(r.revision))),
            None => Ok((Head::default(), None)),
        }
    }

    fn approved_choice_goals(&self) -> Result<Option<(StepGoalsInput, u64)>, RuntimeError> {
        let Some(record) = self.choice_record(GOALS)? else { return Ok(None); };
        let operation = record.value["operation_id"].as_str().ok_or_else(|| refused("choice goal owner absent"))?;
        if !self.core().agent_owner_approved(operation, "set_step_goals")? {
            return Err(RuntimeError::review("choice goal approval not committed"));
        }
        let goals: StepGoalsInput = parse(&record.value["goals"])?;
        goals.validate().map_err(RuntimeError::before_effect)?;
        require_work_goal(&goals)?;
        if record.value["digest"] != recipes::digest(&goals)? {
            return Err(refused("choice goal content changed"));
        }
        Ok(Some((goals, record.revision)))
    }

    fn choice_source(&self, digest: &str) -> Result<String, RuntimeError> {
        if digest == DIGEST { return Ok(SOURCE.into()); }
        let record = self.choice_record(&version_key(digest))?
            .ok_or_else(|| refused("choice version unavailable"))?;
        if record.value["passed"] != true || record.value["digest"] != digest {
            return Err(refused("choice version not admitted"));
        }
        record.value["source_hex"].as_str().map(str::to_owned).ok_or_else(|| refused("choice source absent"))
    }

    fn restore_choice(&self, ctx: &BackendContext<'_>, head: &mut Head, revision: Option<u64>,
        reason: &str, mut updates: Vec<OrchestrationRecordUpdate>) -> Result<bool, RuntimeError>
    {
        let Some(previous) = head.previous.take() else { return Ok(false); };
        let digest = std::mem::replace(&mut head.digest, previous);
        head.observed = Measures::default();
        head.expected = Measures::default();
        head.progress.due = Some(reason.into());
        updates.insert(0, update(CURRENT, revision, head)?);
        updates.push(update(&failed_key(&digest), None, &json!({"agent_id": KEEPER, "digest": digest,
            "restored": head.digest, "reason": reason, "run_id": ctx.operation_id.to_string()}))?);
        self.choice_commit(ctx, updates)?;
        Ok(true)
    }

    pub(super) async fn run_lead_choice(&self, ctx: &BackendContext<'_>, table: &Table,
        recording: &mut LeadChoiceRecording) -> Result<Option<usize>, RuntimeError>
    {
        let (mut head, revision) = self.head()?;
        let timeout = match self.approved_choice_goals() {
            Ok(Some((goals, _))) => u64::from(goals.limits.timeout_ms),
            Ok(None) if head.digest == DIGEST => 1_000,
            _ => return Ok(None),
        };
        for attempt in 0..2 {
            let digest = head.digest.clone();
            let mut answer = ChoiceAttempt { digest: digest.clone(), status: None, output: None, outcome: "source_unavailable".into() };
            if let Ok(source) = self.choice_source(&digest) {
                // The built-in, like a candidate, needs a proof before running.
                answer.outcome = "contract_refused".into();
                if runtime_step::verify_leaf_contract(&source, CONTRACT).await.is_ok() {
                    answer.outcome = "launch_failed".into();
                    if let Ok((status, bytes)) = invoke(&source, &digest, table, timeout).await {
                        answer.status = Some(status);
                        answer.output = Some(improvement::pack(&bytes));
                        match table.admit(status, &bytes, digest == DIGEST) {
                            Ok(chosen) => {
                                answer.outcome = if chosen.is_some() { "chosen" } else { "none" }.into();
                                recording.attempts.push(answer);
                                if self.head()?.0.digest != digest { return Ok(None); }
                                return Ok(chosen);
                            }
                            Err(_) => answer.outcome = "answer_refused".into(),
                        }
                    }
                }
            }
            recording.attempts.push(answer);
            if attempt != 0 || !self.restore_choice(ctx, &mut head, revision, "choice_refused", Vec::new())? { break; }
        }
        Ok(None)
    }

    pub(crate) async fn observe_lead_choice(&self, ctx: &BackendContext<'_>, scope: &StateScope, ws: &WorkstackRecord)
        -> Result<(), RuntimeError>
    {
        if ws.workstack_id != ws.root_id || ws.depth != 0
            || ws.requestor_principal_id != ctx.caller.principal_id || ws.requestor_session_id != ctx.caller.session_id
        { return Ok(()); }
        let Some(decision) = &ws.decision else { return Ok(()); };
        let Some(recording) = &decision.lead_choice else { return Ok(()); };
        let (Some(table), Some(answer), Some(id), Some(policy)) =
            (&recording.table, recording.attempts.last(), &ws.lead_agent_id, &recording.policy_digest)
        else { return Ok(()); };
        if decision.chosen_agent_id != ws.lead_agent_id || answer.status != Some(0) || answer.outcome != "chosen" {
            return Ok(());
        }
        let Some(index) = recording.offered.iter().position(|(agent, _)| agent == id) else { return Ok(()); };
        let root = sha256_hex(ws.root_id.as_bytes());
        let key = format!("{RECORDINGS}{root}");
        if self.choice_record(&key)?.is_some() { return Ok(()); }
        let review = format!("lead_choice:review:{root}");
        let reviewed = self.choice_record(&review)?.is_some();
        if !ws.is_terminal() {
            if ws.lifecycle == WorkstackLifecycle::NeedsReview && !reviewed {
                self.choice_commit(ctx, vec![update(&review, None, &true)?])?;
            }
            return Ok(());
        }
        let steps = self.root_work_units(ctx, ws)?.filter(|n| *n > 0);
        let (mut head, revision) = self.head()?;
        let returned = ws.decision_history.iter().any(|d| d.chosen_agent_id != ws.lead_agent_id);
        let observation = Observation {
            table: table.clone(), index, lifecycle: ws.lifecycle, returned, reviewed, steps,
            unit: WorkUnit::SettledRootFenceStepV1, policy: policy.clone(),
            offered: recording.offered.iter().map(recipes::digest).collect::<anyhow::Result<_>>()?,
            digest: answer.digest.clone(), at: now_ms(),
        };
        let mut updates = vec![update(&key, None, &observation)?];
        if head.digest != answer.digest { return self.choice_commit(ctx, updates); }
        let turn = match ws.lifecycle {
            WorkstackLifecycle::Satisfied if steps.is_some() => Turn::Finished,
            WorkstackLifecycle::Failed => Turn::Failed,
            _ => Turn::Review,
        };
        if returned { head.progress.record(&head.digest, Turn::SentBack, observation.at); }
        head.progress.record(&head.digest, turn, observation.at);
        if head.previous.is_some() && head.observed.samples < improvement::WATCH_STEPS {
            head.observed.add(&observation);
            if head.observed.samples == improvement::WATCH_STEPS && (head.observed.hard_regression(&head.expected, 105)
                || !head.observed.meets_work(&head.expected, 105)) {
                self.restore_choice(ctx, &mut head, revision, "watch_regressed_or_unmeasured", updates)?;
                return Ok(());
            }
        }
        updates.insert(0, update(CURRENT, revision, &head)?);
        self.choice_commit(ctx, updates)?;
        if head.progress.due.is_some() {
            // A failed improvement never changes the already committed outcome.
            if let Err(error) = Box::pin(self.improve_choice(ctx, scope, ws)).await {
                tracing::warn!(reason = %error.message(), "choice improvement not admitted");
            }
        }
        Ok(())
    }

    pub(crate) async fn set_lead_goals(&self, ctx: &BackendContext<'_>, scope: &StateScope, mut goals: StepGoalsInput)
        -> Result<BackendOutcome, RuntimeError>
    {
        require_work_goal(&goals)?;
        if goals.public_cases.is_empty() || goals.hidden_cases.is_empty() || goals.limits.max_input_bytes < (FACTS + CANDIDATES) as u32 {
            return Err(refused("lead choice needs nonempty owner public and hidden cases and room for both inputs"));
        }
        for case in goals.public_cases.iter_mut().chain(&mut goals.hidden_cases) {
            let table = Table::unpack(&case.input_hex).map_err(RuntimeError::before_effect)?;
            let bytes = improvement::unpack(&case.output_hex, ANSWER).map_err(RuntimeError::before_effect)?;
            let status = u64::from(bytes.get(..4) == Some(&[0u8; 4][..]));
            table.admit(status, &bytes, true).map_err(RuntimeError::before_effect)?;
            case.input_hex = improvement::pack(&table.0);
            case.output_hex = improvement::pack(&bytes);
        }
        for (supplied, digest) in [
            (&mut goals.intent_digest, sha256_hex(goals.intent.as_bytes())),
            (&mut goals.public_cases_digest, recipes::digest(&goals.public_cases)?),
            (&mut goals.hidden_cases_digest, recipes::digest(&goals.hidden_cases)?),
        ] {
            if supplied.as_ref().is_some_and(|p| *p != digest) { return Err(refused("lead goal digest mismatch")); }
            *supplied = Some(digest);
        }
        self.ensure_builtins_if_agent(ctx.operation, KEEPER)?;
        let keeper = self.load_agent(scope, KEEPER)?.ok_or_else(|| refused("choice keeper unavailable"))?;
        let revision = self.choice_record(GOALS)?.map(|r| r.revision);
        self.choice_commit(ctx, vec![update(GOALS, revision, &json!({
            "operation_id": ctx.operation_id.to_string(), "digest": recipes::digest(&goals)?, "goals": goals,
        }))?])?;
        Ok(outcome(ctx, serde_json::to_value(AgentOutput::available(self.agent_view(scope, &keeper)?, keeper.revision))?))
    }

    fn reserve_choice_attempt(&self, ctx: &BackendContext<'_>, goals: &StepGoalsInput,
        charge: Option<u64>) -> Result<(), RuntimeError>
    {
        let mut updates = self.attempt_updates(CHOICE_ID, &goals.limits, charge.unwrap_or(0))?;
        if charge.is_some() {
            let (mut head, revision) = self.head()?;
            if head.progress.due.is_none() { return Err(refused("lead improvement not due")); }
            head.progress.attempted();
            updates.push(update(CURRENT, revision, &head)?);
        }
        self.choice_commit(ctx, updates)
    }

    async fn improve_choice(&self, ctx: &BackendContext<'_>, scope: &StateScope, workstack: &WorkstackRecord)
        -> Result<(), RuntimeError>
    {
        let Some((goals, _)) = self.approved_choice_goals()? else { return Ok(()); };
        let Some(keeper) = self.load_agent(scope, KEEPER)? else { return Ok(()); };
        if keeper.status != AgentStatus::Active || keeper.held_version.is_some()
            || !self.runtime.current_grants(ctx.caller).await?.contains(crate::chat_mode_policy::CONTROL_PLANE_GRANT) {
            return Ok(());
        }
        let (head, _) = self.head()?;
        let role = CanonicalExecutorRole::Builder;
        let binding = resolve_role_binding(self.runtime, ctx.caller, role).await?;
        let inference = binding.role.inference.as_ref().ok_or_else(|| refused("builder inference not delegated"))?;
        if inference.profile.provider_reference != "xai.grok_47" || inference.profile.model != "grok-4.7" {
            return Err(RuntimeError::denied("lead improvement requires the approved subscription"));
        }
        workstack.budget.validate(now_ms()).map_err(RuntimeError::before_effect)?;
        if !binding.role.disclose_result || !workstack.intent.read_only
            || inference.spend_quote_microunits > workstack.budget.max_cost_microunits
            || inference.token_quote > workstack.budget.max_output_tokens {
            return Err(RuntimeError::review("read-only improvement budget unavailable"));
        }
        binding.role.permits_intent(&ctx.caller.principal_id, &workstack.intent, now_ms())
            .map_err(RuntimeError::before_effect)?;
        let recordings = self.recordings(&head.digest)?;
        if recordings.len() < improvement::MIN_REPLAY as usize || recordings.iter().any(|r| r.steps.is_none()) {
            return Ok(());
        }
        // Keep private matching pins out of the improvement model's input.
        let examples = recordings.iter().map(|r| json!({
            "table":r.table, "chosen_index":r.index, "outcome":r.lifecycle, "returned":r.returned,
            "reviewed":r.reviewed, "unit":r.unit, "steps":r.steps,
        })).collect::<Vec<_>>();
        let prompt = json!({
            "task": "Improve the isolated x86-64 lead routine. Return one fenced block of hex bytes only. Inputs and outputs are packed z<length>;offset:hex. No calls, no state, no permission decisions.",
            "abi": CONTRACT, "source": self.choice_source(&head.digest)?,
            "why": head.progress.due, "intent": goals.intent, "measures": goals.measures,
            "public_cases": goals.public_cases, "choices": examples,
        }).to_string();
        if prompt.len() as u64 > workstack.budget.max_context_bytes - workstack.budget.reserved_output_bytes - workstack.budget.reserved_tool_bytes {
            return Err(RuntimeError::review("lead improvement context exceeds budget"));
        }
        self.reserve_choice_attempt(ctx, &goals, Some(inference.spend_quote_microunits))?;
        let op = &inference.operation;
        let (reply, receipt) = self.call_via_fuse_as_pinned(ctx, KEEPER, &keeper.role, role, workstack,
            &op.plugin_id, &op.method, thinking_arguments(inference, &prompt), Some(binding.revision)).await?;
        if !receipt.success { return Err(RuntimeError::review("choice proposal did not complete")); }
        let source_hex = reply["text"].as_str().or_else(|| reply["content"].as_str())
            .and_then(improvement::candidate_source).ok_or_else(|| refused("no lead routine proposed"))?;
        let input = StepVersionInput {
            agent_id: CHOICE_ID.into(), base_digest: Some(head.digest), source_hex,
            intent_digest: goals.intent_digest, public_cases_digest: goals.public_cases_digest,
            hidden_cases_digest: goals.hidden_cases_digest,
        };
        self.gate_choice(ctx, input, true, true).await?;
        Ok(())
    }

    pub(crate) async fn check_lead_step(&self, ctx: &BackendContext<'_>, input: StepVersionInput, submit: bool)
        -> Result<BackendOutcome, RuntimeError>
    {
        self.gate_choice(ctx, input, submit, false).await
    }

    async fn gate_choice(&self, ctx: &BackendContext<'_>, input: StepVersionInput, submit: bool, reserved: bool)
        -> Result<BackendOutcome, RuntimeError>
    {
        let scope = private_scope(ctx);
        let (mut head, revision) = self.head()?;
        let mut steps = Vec::new();
        let mut candidate = String::new();
        let mut step_number = 1u8;
        let mut name = "intake";
        let mut goal_revision = None;
        let result: Result<Measures, &'static str> = async {
            input.validate().map_err(|_| "invalid submission")?;
            let (_, digest) = step::step_source_digest(&input.source_hex).map_err(|_| "invalid source")?;
            candidate = digest;
            if input.base_digest.as_ref() != Some(&head.digest) || head.digest == candidate
                || self.choice_record(&failed_key(&candidate)).map_err(|_| "failure history unavailable")?.is_some()
                || self.choice_record(&version_key(&candidate)).map_err(|_| "version history unavailable")?.is_some() {
                return Err("stale base, reused or previously refused digest");
            }
            let keeper = self.load_agent(&scope, KEEPER).map_err(|_| "keeper unavailable")?.ok_or("keeper absent")?;
            if keeper.status != AgentStatus::Active || keeper.held_version.is_some() {
                return Err("choice keeper unavailable or held");
            }
            let (goals, approved_revision) = self.approved_choice_goals()
                .map_err(|_| "goals unavailable")?.ok_or("owner goals absent")?;
            goal_revision = Some(approved_revision);
            if input.intent_digest.is_none() || input.intent_digest != goals.intent_digest
                || input.public_cases_digest.is_none() || input.public_cases_digest != goals.public_cases_digest
                || input.hidden_cases_digest.is_none() || input.hidden_cases_digest != goals.hidden_cases_digest
                || goals.public_cases.is_empty() || goals.hidden_cases.is_empty() {
                return Err("owner goal or test pins differ");
            }
            if !reserved {
                self.reserve_choice_attempt(ctx, &goals, None).map_err(|_| "daily attempt limit or contention")?;
            }
            let timeout = u64::from(goals.limits.timeout_ms);
            macro_rules! advance {
                ($detail:expr, $next:literal) => {{
                    steps.push(GateStepResult { step: step_number, name: name.into(), passed: true,
                        detail: $detail.into(), digests: vec![candidate.clone()] });
                    step_number += 1;
                    name = $next;
                }};
            }
            advance!("owner pins and limits admitted", "fmt_lint");
            runtime_step::verify_format_and_lint(&input.source_hex).await.map_err(|_| "source format or lint refused")?;
            advance!("pinned format and lint accepted", "contract");
            runtime_step::verify_leaf_contract(&input.source_hex, CONTRACT).await.map_err(|_| "choice contract refused")?;
            advance!("fixed lead buffers verified", "public_cases");
            for (cases, next) in [(&goals.public_cases, "hidden_cases"), (&goals.hidden_cases, "replay")] {
                for case in cases {
                    let table = Table::unpack(&case.input_hex).map_err(|_| "invalid goal table")?;
                    let expected = improvement::unpack(&case.output_hex, ANSWER).map_err(|_| "invalid goal answer")?;
                    let (status, bytes) = invoke(&input.source_hex, &candidate, &table, timeout).await
                        .map_err(|_| "isolated case failed")?;
                    if bytes != expected || table.admit(status, &bytes, false).is_err() { return Err("owner case refused"); }
                }
                steps.push(GateStepResult { step: step_number, name: name.into(), passed: true,
                    detail: format!("{} owner cases passed", cases.len()), digests: vec![candidate.clone()] });
                step_number += 1;
                name = next;
            }
            let observations = self.recordings(&head.digest).map_err(|_| "recordings unavailable or wrong units")?;
            if observations.len() < improvement::MIN_REPLAY as usize { return Err("insufficient recordings"); }
            if observations.iter().any(|r| r.steps.is_none_or(|n| n == 0)) { return Err("incomplete settled root work"); }
            let current = self.choice_source(&head.digest).map_err(|_| "current version unavailable")?;
            runtime_step::verify_leaf_contract(&current, CONTRACT).await.map_err(|_| "current contract refused")?;
            let mut baseline = Measures::default();
            let mut challenger = Measures::default();
            for observed in &observations {
                let table = Table::unpack(&observed.table).map_err(|_| "invalid recording")?;
                for (source, pin, totals) in [
                    (&current, &head.digest, &mut baseline), (&input.source_hex, &candidate, &mut challenger),
                ] {
                    let (status, output) = invoke(source, pin, &table, timeout).await.map_err(|_| "replay launch failed")?;
                    let index = table.admit(status, &output, pin == DIGEST).map_err(|_| "refused replay answer")?
                        .ok_or("replay lost a request")?;
                    if pin == &head.digest && index != observed.index { return Err("historical selection changed"); }
                    totals.estimate(observed, index, &observations)?;
                }
            }
            advance!("settled root fence steps replayed; alternatives estimated from matched outcomes", "buffer_gate");
            let mut seeded = Table::unpack(&observations[0].table).map_err(|_| "invalid recorded table")?;
            let mut seed = 0x9e3779b97f4a7c15u64;
            for byte in &mut seeded.0[FACTS + 512..] {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                *byte = (seed >> 32) as u8;
            }
            let (status, output) = invoke(&input.source_hex, &candidate, &seeded, timeout).await.map_err(|_| "seeded input failed")?;
            seeded.admit(status, &output, false).map_err(|_| "seeded answer refused")?;
            seeded.0[..4].fill(0xff);
            let (status, output) = invoke(&input.source_hex, &candidate, &seeded, timeout).await.map_err(|_| "broken input failed")?;
            if status != 2 || output.iter().any(|&b| b != 0) { return Err("unknown form not refused"); }
            advance!("seeded and broken buffers handled", "coverage");
            let required = |term: &str| goals.measures.iter().any(|m| m.to_ascii_lowercase().contains(term))
                || goals.intent.to_ascii_lowercase().contains(term);
            if required("coverage") { return Err("required guest coverage unavailable; not run"); }
            advance!("coverage not requested; not run", "prove");
            if required("property") || required("proof") || required("prove") {
                return Err("required solver unavailable; proof not run");
            }
            advance!("proof not requested; not run", "compare");
            if challenger.hard_regression(&baseline, 100) || !challenger.meets_work(&baseline, 98) {
                return Err("hard regression or less than 2% improvement in settled steps per finish");
            }
            Ok(challenger)
        }.await;
        let passed = result.is_ok();
        let detail = result.as_ref().err().copied().unwrap_or("estimated settled root steps per finish improved by at least 2%");
        let last = GateStepResult { step: step_number, name: name.into(), passed, detail: detail.into(),
            digests: vec![head.digest.clone(), candidate.clone()] };
        steps.push(last.clone());
        let gate = StepGateOutput {
            agent_id: CHOICE_ID.into(), base_digest: input.base_digest, candidate_digest: candidate.clone(),
            passed, steps_run: steps, first_failure: (!passed).then_some(last),
            outcome: Some(if passed { MethodOutcome::Available } else { MethodOutcome::Refused }),
            reason: (!passed).then(|| detail.to_owned()),
        };
        let mut updates = Vec::new();
        let entry = json!({"agent_id": KEEPER, "run_id": ctx.operation_id.to_string(), "gate": gate, "submit": submit,
            "objective": goal_revision.map(|_| "work_per_finished_request"), "unit": WorkUnit::SettledRootFenceStepV1,
            "source": "terminal_owner_workstack_turn_fence", "goal_revision": goal_revision,
            "replay_scale": REPLAY_SCALE, "estimate": result.as_ref().ok()});
        if let Ok(expected) = result {
            if submit {
                if self.choice_record(GOALS)?.map(|r| r.revision) != goal_revision {
                    return Err(RuntimeError::review("owner goals changed during replay"));
                }
                head.previous = Some(std::mem::replace(&mut head.digest, candidate.clone()));
                head.observed = Measures::default();
                head.expected = expected;
                head.progress.attempted();
                updates.push(update(CURRENT, revision, &head)?);
                updates.push(update(&version_key(&candidate), None, &json!({"passed": true, "source_hex": input.source_hex,
                    "digest": candidate, "admission": entry}))?);
            }
        } else if step_number > 1 {
            updates.push(update(&failed_key(&candidate), None, &entry)?);
        }
        updates.push(update(&format!("lead_choice:gate:{}", ctx.operation_id), None, &entry)?);
        self.choice_commit(ctx, updates)?;
        Ok(outcome(ctx, serde_json::to_value(gate)?))
    }

    fn recordings(&self, digest: &str) -> Result<Vec<Observation>, RuntimeError> {
        let mut after = None;
        let mut observations = Vec::new();
        loop {
            let page = self.core().agent_shared_list(RECORDINGS, after.as_deref(), 256)
                .map_err(RuntimeError::before_effect)?;
            for (_, record) in &page {
                let row = parse::<Observation>(&record.value)?;
                if row.digest == digest { observations.push(row); }
            }
            observations.sort_by_key(|r| std::cmp::Reverse(r.at));
            observations.truncate(improvement::RECORDINGS as usize);
            if page.len() < 256 { return Ok(observations); }
            after = page.last().map(|(key, _)| key.clone());
        }
    }
}
