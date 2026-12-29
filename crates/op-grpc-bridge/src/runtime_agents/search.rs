//! The caller owns retrieval and disclosure; the builder owns only the
//! numerical decision and its measured history. There is no shell action.
use super::*;
use crate::runtime_search;
use op_plugins::state_plugins::cognitive::{
    SearchOffer, SearchReading, SearchSource, SearchSourceState, SearchStepAction,
    SearchStepInput, SearchStepOutput,
};
use serde::{Deserialize, Serialize};

const ID: &str = "search";
const METHOD: &str = "search_step";
const HISTORY: usize = 100;
const WINDOW_MS: i64 = 600_000;

/// The envelope pins one owner-approved project, with no arguments, paths or
/// model selection from the question. Each mounted hop re-resolves the exact
/// operation, budget, identity, schema, grant and owner proof.
pub(crate) struct Session {
    work: WorkstackRecord,
    partition: Option<String>,
    search_id: String,
}

impl Session {
    pub(crate) async fn open(
        ctx: &BackendContext<'_>, search_id: String, partition: Option<String>,
    ) -> Result<Self, RuntimeError> {
        let binding = crate::runtime_execution_delegation::resolve_role_binding(
            ctx.runtime, ctx.caller, CanonicalExecutorRole::Builder,
        ).await.map_err(|_| RuntimeError::denied("the agents' container is not bound; the owner binds `builder`"))?;
        let now = now_ms();
        let role = binding.role;
        role.validate(now).map_err(RuntimeError::before_effect)?;
        if !role.disclose_result || !role.operations.iter().any(|op| {
            op.plugin_id == AGENT_DOMAIN && op.method == METHOD
        }) {
            return Err(RuntimeError::denied("builder is not bound for search decisions and disclosure"));
        }
        let mut budget = role.budget;
        budget.deadline_unix_ms = budget.deadline_unix_ms.min(role.expires_unix_ms).min(now + 30_000);
        if ctx.checkpoint_target.method != "search_improvement" {
            budget.max_tool_calls = 1;
            budget.max_transitions = 1;
            budget.max_cost_microunits = 1;
        }
        let parent = ctx.operation_id.to_string();
        let work = WorkstackRecord {
            workstack_id: format!("workstack:search:{parent}"), root_id: parent,
            requestor_principal_id: ctx.caller.principal_id.clone(),
            requestor_session_id: ctx.caller.session_id.clone(),
            lead_agent_id: Some(ID.into()), named_agent_id: Some(ID.into()),
            component_id: None, agents_asked: Vec::new(), phases: Vec::new(),
            intent: recipes::IntentSpec {
                goal: "Choose authorized search sources from numerical facts".into(),
                desired_output_contract: json!({"type":"object"}),
                success_evidence: vec!["agents.search_step".into()],
                project_id: role.project_id, resources: Vec::new(), read_only: true,
                constraints: Vec::new(), dependencies: Vec::new(), source_refs: Vec::new(),
                budget: budget.clone(),
            },
            budget, evidence: Vec::new(), result: None, lifecycle: WorkstackLifecycle::Led,
            depth: 0, expansion_count: 1, pending_reasons: Vec::new(), workflow_refs: Vec::new(),
            ask_refs: Vec::new(), decision: None, decision_history: Vec::new(),
            coordination: None, replies: Vec::new(),
            created_at_unix_ms: now, updated_at_unix_ms: now, revision: 1,
        };
        work.validate().map_err(RuntimeError::before_effect)?;
        Ok(Self { work, partition, search_id })
    }

    pub(crate) async fn call(
        &self, ctx: &BackendContext<'_>, action: SearchStepAction,
    ) -> Result<SearchStepOutput, RuntimeError> {
        let request = SearchStepInput {
            search_id: self.search_id.clone(), partition: self.partition.clone(), action,
        };
        let arguments = serde_json::to_value(request)?;
        let controller = AgentController::new(ctx.runtime);
        let (value, receipt) = controller.call_via_fuse(
            ctx, ID, "builder", &self.work, AGENT_DOMAIN, METHOD, arguments,
        ).await?;
        if !receipt.success || receipt.result != value {
            return Err(RuntimeError::review("search decision was not receipted"));
        }
        Ok(serde_json::from_value(value)?)
    }
}

pub(crate) fn reject_candidate(ctx: &BackendContext<'_>, digest: &str) -> Result<(), RuntimeError> {
    AgentController::new(ctx.runtime).record_turn(ctx, ID, digest, Turn::Refused)
}

pub(crate) fn improvement_due(ctx: &BackendContext<'_>) -> bool {
    AgentController::new(ctx.runtime).step_progress(&private_scope(ctx), ID)
        .is_ok_and(|(progress, _)| progress.due.is_some())
}

/// Only the host's post-commit callback can mint this policy. No caller
/// supplies a goal, replay data, provider, or executor identity.
pub(super) async fn improve(ctx: &BackendContext<'_>, args: &Value) -> Result<BackendOutcome, RuntimeError> {
    let input: IdInput = parse(args)?;
    let parent = ctx.caller.parent_operation_id()
        .ok_or_else(|| RuntimeError::denied("improvement has no search parent"))?;
    if input.id != ID || ctx.checkpoint.is_none()
        || !ctx.checkpoint_target.attribution.as_ref().is_some_and(|proof| {
            proof.agent_id.as_deref() == Some(ID) && proof.policy_id == "search-improvement"
                && proof.run_id == parent && proof.root_id == parent
                && proof.requestor_principal_id == ctx.caller.principal_id
                && proof.requestor_session_id == ctx.caller.session_id
                && proof.requestor_session_genesis == ctx.caller.session_genesis
        })
    {
        return Err(RuntimeError::denied("not an admitted search improvement"));
    }
    let origin = ctx.runtime.core().recover_operation(
        parent, &ctx.caller.principal_id, &ctx.caller.session_id,
    ).map_err(RuntimeError::before_effect)?;
    if origin.status != op_state_store::method_receipt::MethodRecoveryStatus::Completed
        || origin.terminal.is_none() || origin.plugin_id.as_deref() != Some("cognitive")
        || !matches!(origin.method.as_deref(), Some("search" | "search_outcome"))
    {
        return Err(RuntimeError::denied("search origin was not completed"));
    }
    let controller = AgentController::new(ctx.runtime);
    let work = Session::open(ctx, parent.to_owned(), None).await?.work;
    controller.improve_if_due(ctx, ID, &work).await?;
    let (progress, revision) = controller.step_progress(&private_scope(ctx), ID)?;
    let output = match revision {
        Some(revision) => RecordOutput::available(json!({"due":progress.due}), revision),
        None => RecordOutput::not_found("search has no tracked progress"),
    };
    Ok(outcome(ctx, serde_json::to_value(output)?))
}

/// One rolling window for the builder, never a copy of anybody's query or hits.
#[derive(Serialize, Deserialize)]
struct Record {
    id: String,
    owner: String,
    sequence: u64,
    digest: String,
    started: i64,
    offers: Vec<SearchOffer>,
    chosen: Vec<SearchSource>,
    hits: Vec<u8>,
    readings: Vec<SearchReading>,
    elapsed_ms: Option<u64>,
    work: u32,
    outcome: Option<String>,
    used: Option<u8>,
    probe: Option<SearchSource>,
    observed: Option<SearchReading>,
}

#[derive(Default, Serialize, Deserialize)]
struct History {
    sequence: u64,
    rows: std::collections::VecDeque<Record>,
}

impl History {
    fn track_record(&self) -> runtime_search::TrackRecord {
        runtime_search::SOURCES.map(|source| {
            let (mut value, mut count, mut elapsed, mut timed) = (0i64, 0i64, 0u64, 0u64);
            for row in &self.rows {
                for reading in row.readings.iter().chain(&row.observed).filter(|r| r.source == source) {
                    elapsed = elapsed.saturating_add(reading.elapsed_ms);
                    timed += 1;
                }
                if !row.chosen.contains(&source) { continue; }
                match row.outcome.as_deref() {
                    Some("failed" | "sent_back") => value -= 1,
                    Some("finished") if row.used.and_then(|i| row.hits.get(usize::from(i))).copied() == Some(source as u8) => value += 1,
                    _ => continue,
                }
                count += 1;
            }
            (value * 1_000 / count.max(1), elapsed / timed.max(1))
        })
    }

    fn current(&mut self, id: &str, owner: &str) -> Result<&mut Record, RuntimeError> {
        self.rows.iter_mut().find(|row| row.id == id && row.owner == owner)
            .ok_or_else(|| RuntimeError::denied("no such recorded search in the current scope"))
    }
}

pub(crate) async fn dispatch(ctx: &BackendContext<'_>, args: &Value) -> Result<BackendOutcome, RuntimeError> {
    let input: SearchStepInput = parse(args)?;
    let proof = ctx.checkpoint_target.attribution.as_ref()
        .ok_or_else(|| RuntimeError::denied("search requires a delegated decision"))?;
    let parent = ctx.caller.parent_operation_id()
        .ok_or_else(|| RuntimeError::denied("search requires a tracked parent"))?;
    if ctx.checkpoint.is_none() || proof.agent_id.as_deref() != Some(ID)
        || proof.policy_id != "builder" || proof.run_id != format!("workstack:search:{parent}")
        || proof.root_id != parent || proof.executor_session_id != ctx.caller.session_id
        || proof.requestor_session_id == ctx.caller.session_id
        || proof.requestor_principal_id == ctx.caller.principal_id
    {
        return Err(RuntimeError::denied("search delegation does not match the mounted request"));
    }
    let origin = ctx.runtime.core().recover_operation(parent, &proof.requestor_principal_id, &proof.requestor_session_id)
        .map_err(RuntimeError::before_effect)?;
    let feedback = matches!(input.action, SearchStepAction::Used { .. });
    let expected = if feedback { "search_outcome" } else { "search" };
    if origin.plugin_id.as_deref() != Some("cognitive") || origin.method.as_deref() != Some(expected)
        || origin.terminal.is_some() || (matches!(input.action,
            SearchStepAction::Choose { .. } | SearchStepAction::Complete { .. }) && input.search_id != parent)
    {
        return Err(RuntimeError::denied("no matching admitted search operation"));
    }
    let owner = input.partition.as_ref().map(|partition| recipes::digest(&(
        &proof.requestor_principal_id, &proof.requestor_session_id,
        &proof.requestor_session_genesis, partition,
    ))).transpose().map_err(RuntimeError::before_effect)?;
    let controller = AgentController::new(ctx.runtime);
    let scope = private_scope(ctx);
    let agent = controller.load_agent(&scope, ID)?.filter(|a| a.role == "builder" && a.accepts_new_messages())
        .ok_or_else(|| RuntimeError::denied("search agent is unavailable"))?;
    let digest = agent.pinned_step().unwrap_or(runtime_step::SEARCH_STEP_DIGEST);
    let recordable = owner.is_some();
    if !recordable {
        let SearchStepAction::Choose { offers, found } = input.action else {
            return Err(RuntimeError::denied("personal searches do not have an outcome"));
        };
        let (choices, _) = runtime_search::choose(ctx, &offers, found, digest, None).await?;
        return Ok(outcome(ctx, serde_json::to_value(SearchStepOutput { choices, probe: None })?));
    }
    let owner = owner.ok_or_else(|| refused("search has no partition"))?;
    controller.ensure_builtins_if_agent(ctx.operation, ID)?;
    let key = "search_record:recent";
    let known = controller.core().orchestration_get(&scope, AGENT_DOMAIN, key)
        .map_err(RuntimeError::before_effect)?;
    let (mut history, revision) = match known {
        Some(record) => (serde_json::from_value::<History>(record.value)?, Some(record.revision)),
        None => (History::default(), None),
    };
    let now = now_ms();
    let mut result = SearchStepOutput::default();
    let mut measured = Vec::new();
    let id = input.search_id;
    match input.action {
        SearchStepAction::Choose { offers, found } => {
            let first = offers.iter().all(|offer| !offer.asked);
            if first {
                if !controller.takes_requests(&scope, ID)? || history.rows.iter().any(|row| row.id == id) {
                    return Err(RuntimeError::review("search agent is resting or the search already started"));
                }
                controller.begin_trial(ctx, ID)?;
                history.sequence = history.sequence.checked_add(1).ok_or_else(|| refused("search sequence exhausted"))?;
                if history.rows.len() == HISTORY { history.rows.pop_front(); }
                history.rows.push_back(Record {
                    id: id.clone(), owner: owner.clone(), sequence: history.sequence,
                    digest: digest.to_owned(), started: now,
                    offers: offers.clone(), chosen: Vec::new(), hits: Vec::new(), readings: Vec::new(),
                    work: 0, elapsed_ms: None, outcome: None, used: None, probe: None, observed: None,
                });
            }
            let track = history.track_record();
            let row = history.current(&id, &owner)?;
            if row.elapsed_ms.is_some() || row.digest != digest || row.offers.len() != offers.len()
                || row.offers.iter().zip(&offers).any(|(old, next)| old.source != next.source
                    || old.fit != next.fit || old.exact != next.exact || next.asked != row.chosen.contains(&next.source))
            {
                return Err(RuntimeError::denied("search offers or step changed"));
            }
            let (choices, inputs) = runtime_search::choose(ctx, &offers, found, digest, Some(&track)).await?;
            if first {
                controller.record_step_replay(ctx, ID, row.sequence, &inputs);
            }
            result.choices = choices.into_iter().take(3 - row.chosen.len()).collect();
            row.work += 1 + result.choices.len() as u32;
            row.chosen.extend_from_slice(&result.choices);
        }
        SearchStepAction::Complete { hits, readings, elapsed_ms, repeated } => {
            let row = history.current(&id, &owner)?;
            if row.elapsed_ms.is_some() || readings.len() != row.chosen.len()
                || !readings.iter().map(|r| r.source).eq(row.chosen.iter().copied())
                || hits.iter().any(|source| !readings.iter().any(|r| r.source == *source && r.state == SearchSourceState::Answered))
            {
                return Err(RuntimeError::denied("search observation is not a result of this decision"));
            }
            row.elapsed_ms = Some(elapsed_ms);
            row.readings = readings;
            row.hits = hits.into_iter().map(|source| source as u8).collect();
            if row.hits.is_empty() {
                row.outcome = Some("failed".into());
                measured.push((row.digest.clone(), row.sequence, Turn::Failed, row.work));
            }
            if row.sequence % 20 == 0 {
                row.probe = row.offers.iter().map(|offer| offer.source).find(|s| !row.chosen.contains(s));
                result.probe = row.probe;
            }
            if let Some(previous) = repeated
                && previous != id && let Ok(old) = history.current(&previous, &owner)
                && old.elapsed_ms.is_some() && old.outcome.is_none() && (0..=WINDOW_MS).contains(&(now - old.started))
            {
                old.outcome = Some("sent_back".into());
                measured.push((old.digest.clone(), old.sequence, Turn::SentBack, old.work));
            }
        }
        SearchStepAction::Used { hit } => {
            let row = history.current(&id, &owner)?;
            if row.elapsed_ms.is_none() || row.hits.get(usize::from(hit)).is_none() || row.outcome.is_some() {
                return Err(RuntimeError::denied("search hit was not returned or was already counted"));
            }
            row.outcome = Some("finished".into());
            row.used = Some(hit);
            measured.push((row.digest.clone(), row.sequence, Turn::Finished, row.work));
        }
        SearchStepAction::Probe { reading } => {
            let row = history.current(&id, &owner)?;
            if row.probe != Some(reading.source) || row.observed.is_some() {
                return Err(RuntimeError::denied("this source was not selected for observation"));
            }
            row.observed = Some(reading);
        }
    }
    let writer = controller.core().orchestration_writer(ctx.operation, AGENT_DOMAIN, key)
        .map_err(RuntimeError::before_effect)?;
    controller.core().orchestration_cas(&writer, revision, serde_json::to_value(history)?)
        .map_err(RuntimeError::before_effect)?;
    for (version, sequence, turn, work) in measured {
        if version == digest {
            controller.record_step_outcome(ctx, ID, sequence, digest, turn, Some(u64::from(work)))?;
        }
    }
    Ok(outcome(ctx, serde_json::to_value(result)?))
}
