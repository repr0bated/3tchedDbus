//! A timed Wait is a private continuation of one committed turn. The sleep and
//! commit subscription are only doorbells; neither can consume the wait, run a
//! step, or supply an operation to the agent.
use super::*;
use inbox::{EPOCH, TurnFence, append, change, update, working};
use op_state_store::method_receipt::MethodRecoveryStatus;
use tokio::sync::{Semaphore, broadcast::error::RecvError};
use tokio::time::{Duration, Instant};

// Bound pending event deliveries, not the number of agents or model calls.
static WAITING: Semaphore = Semaphore::const_new(64);
static DELIVERING: Semaphore = Semaphore::const_new(2);

#[derive(serde::Serialize, serde::Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Status {
    Armed,
    Paused,
    Cancelled,
    Interrupted,
    Elapsed,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Timer {
    status: Status,
    epoch: Uuid,
    turn: Uuid,
    parent: Uuid,
    operation: Uuid,
    workstack_revision: u64,
    root_id: String,
    agent_id: String,
    definition_version: u64,
    step_digest: Option<String>,
    source: String,
    source_revision: u64,
    deadline_unix_ms: i64,
    // Only the host's proven before-dispatch refusal can create this message.
    // No operation, argument, or grant is accepted from a timer caller.
    retry: Option<MessageRecord>,
}

impl Timer {
    fn accepts_wake(
        &self, turn: &TurnFence, epoch: Uuid, operation: Uuid, parent: Option<&str>, now: i64,
    ) -> bool {
        self.status == Status::Armed && self.operation == operation
            && self.epoch == epoch && turn.epoch == epoch && turn.owner == self.turn
            && !turn.in_flight && now >= self.deadline_unix_ms
            && parent == Some(self.parent.to_string().as_str())
    }
}

fn key(id: &str) -> String { format!("agent_timer:{id}") }

fn load(ctx: &BackendContext<'_>, id: &str) -> Result<Option<(Timer, u64)>, RuntimeError> {
    ctx.runtime.core().orchestration_get(&private_scope(ctx), AGENT_DOMAIN, &key(id))?
        .map(|r| Ok((serde_json::from_value(r.value)?, r.revision))).transpose()
}

/// Part of the same CAS as the read message, state, actions and turn owner.
/// A zero deadline is an ordinary wait for a reply, not a timer.
pub(super) fn stage(
    ctx: &BackendContext<'_>, ws: &WorkstackRecord, message: &MessageRecord,
    actions: &[step::StepAction], facts: &step::OrderedFacts,
    updates: &mut Vec<OrchestrationRecordUpdate>,
) -> Result<(), RuntimeError> {
    let Some(wait) = actions.iter().find(|a| a.kind == AgentActionKind::Wait && a.deadline_unix_ms != 0)
        else { return Ok(()) };
    let deadline = wait.deadline_unix_ms;
    if actions.len() != 1 || !working(ws) || deadline <= facts.facts.now_unix_ms
        || deadline > ws.budget.deadline_unix_ms
        || message.budget_share.as_ref().is_some_and(|b| deadline > b.deadline_unix_ms)
    {
        return Err(RuntimeError::review("ambiguous or out-of-budget timer"));
    }
    let fact = facts.entry(wait.target).ok_or_else(|| refused("timer target was not offered"))?;
    let controller = AgentController::new(ctx.runtime);
    let retry = if fact.kind == step::FACT_RESULT && fact.flags & step::FACT_FLAG_RETRY_ALLOWED != 0 {
        if fact.flags & (step::FACT_FLAG_UNKNOWN_EFFECT | step::FACT_FLAG_UNKNOWN_OPERATION) != 0
            || !(1..=2).contains(&fact.count) || deadline < fact.value2 || deadline >= fact.value3
        {
            return Err(RuntimeError::review("retry is not within its proven attempt window"));
        }
        Some(controller.retry_message(message, wait, facts)?)
    } else {
        None
    };
    let agent = controller.load_agent(&private_scope(ctx), &message.agent_id)?
        .ok_or_else(|| refused("timer agent missing"))?;
    let id = &ws.workstack_id;
    let previous = ctx.runtime.core().orchestration_get(&private_scope(ctx), AGENT_DOMAIN, &key(id))?;
    updates.push(update(key(id), previous.map(|r| r.revision), Timer {
        status: Status::Armed, epoch: *EPOCH, turn: ctx.operation_id, parent: ctx.operation_id,
        operation: Uuid::new_v4(), workstack_revision: ws.revision, root_id: ws.root_id.clone(),
        agent_id: agent.agent_id, definition_version: agent.definition_version, step_digest: agent.step_digest,
        source: message.message_id.clone(), source_revision: message.revision,
        deadline_unix_ms: deadline, retry,
    })?);
    Ok(())
}

/// Control invalidates a sleeping callback in the workstack's own CAS. A
/// resume keeps the absolute deadline and original turn, never a new budget.
pub(super) fn control(
    ctx: &BackendContext<'_>, ws: &WorkstackRecord, updates: &mut Vec<OrchestrationRecordUpdate>,
) -> Result<(), RuntimeError> {
    let Some((mut timer, revision)) = load(ctx, &ws.workstack_id)? else { return Ok(()) };
    if timer.workstack_revision.checked_add(1) != Some(ws.revision)
        || !matches!(timer.status, Status::Armed | Status::Paused) { return Ok(()) }
    timer.status = match ws.lifecycle {
        WorkstackLifecycle::Cancelled | WorkstackLifecycle::CancelRequested => {
            timer.retry = None;
            Status::Cancelled
        }
        WorkstackLifecycle::Paused => Status::Paused,
        WorkstackLifecycle::Working if timer.status == Status::Paused && timer.epoch == *EPOCH => {
            timer.parent = ctx.operation_id;
            timer.operation = Uuid::new_v4();
            Status::Armed
        }
        _ => return Err(RuntimeError::review("timer requires original owner reconciliation")),
    };
    timer.workstack_revision = ws.revision;
    updates.push(update(key(&ws.workstack_id), Some(revision), timer)?);
    Ok(())
}

/// A new process has no right to reconstruct an old caller. Only an admitted
/// owner may reconcile the old wait, and that reconciliation starts no work.
pub(super) fn interrupt(
    ctx: &BackendContext<'_>, ws: &mut WorkstackRecord, updates: &mut Vec<OrchestrationRecordUpdate>,
) -> Result<bool, RuntimeError> {
    let Some((mut timer, revision)) = load(ctx, &ws.workstack_id)? else { return Ok(false) };
    if timer.epoch == *EPOCH || timer.workstack_revision != ws.revision || ws.is_terminal()
        || !matches!(timer.status, Status::Armed | Status::Paused) { return Ok(false) }
    timer.status = Status::Interrupted;
    timer.retry = None;
    updates.push(update(key(&ws.workstack_id), Some(revision), timer)?);
    ws.lifecycle = WorkstackLifecycle::Interrupted;
    ws.pending_reasons = vec!["timer_owner_interrupted".into()];
    Ok(true)
}

/// The original admitted owner alone arms the one-shot. Subscribe before
/// yielding the gate so a racing pause, cancellation or reply cannot be lost.
pub(super) fn arm(ctx: &BackendContext<'_>, id: &str) -> Result<(), RuntimeError> {
    let Some((timer, revision)) = load(ctx, id)? else { return Ok(()) };
    if timer.status != Status::Armed || timer.epoch != *EPOCH || timer.parent != ctx.operation_id {
        return Ok(());
    }
    let scope = private_scope(ctx);
    let Some((mut ws, _)) = AgentController::new(ctx.runtime).load_workstack(&scope, id)? else { return Ok(()) };
    if !working(&ws) || ws.revision != timer.workstack_revision { return Ok(()) }
    let Ok(slot) = WAITING.try_acquire() else {
        ws.lifecycle = WorkstackLifecycle::NeedsReview;
        ws.pending_reasons = vec!["timer_capacity_exhausted".into()];
        return inbox::save_request(ctx, &mut ws);
    };
    let runtime = ctx.runtime.clone();
    let mut commits = runtime.core().subscribe_commits();
    let release = runtime.root_release(ctx.caller)?;
    let mut actor = ctx.caller.for_background();
    actor.set_parent_operation_id(timer.parent);
    let operation = timer.operation;
    let args = json!({"id":id,"expected_revision":revision});
    let checkpoint = ctx.timer_checkpoint(&actor, operation, &args, id, &timer.root_id, &timer.agent_id)?;
    let workstack = workstack_key(id);
    let expected = timer.workstack_revision;
    let due = timer.deadline_unix_ms;
    tokio::spawn(async move {
        release.wait().await;
        let delay = due.saturating_sub(now_ms()).max(0) as u64;
        let deadline = Instant::now() + Duration::from_millis(delay);
        let current = || matches!(runtime.core().orchestration_get(&scope, AGENT_DOMAIN, &workstack),
            Ok(Some(record)) if record.revision == expected);
        loop {
            tokio::select! {
                biased;
                _ = tokio::time::sleep_until(deadline) => break,
                notice = commits.recv() => match notice {
                    Ok(n) if !n.state_committed || n.plugin_id != AGENT_DOMAIN || n.scope != scope => continue,
                    Err(RecvError::Closed) => return,
                    Ok(_) | Err(RecvError::Lagged(_)) => if !current() { return },
                }
            }
        }
        let Ok(_delivery) = DELIVERING.acquire().await else { return };
        drop(slot);
        if !current() { return }
        if runtime.invoke_fuse_with_checkpoint(&actor, AGENT_DOMAIN, "timer_elapsed", args, operation, checkpoint).await.is_err() {
            tracing::warn!(%operation, "agent timer not delivered; reconcile the original operation, never retry");
        }
    });
    Ok(())
}

/// An ordinary mounted call, not the sleeper, owns the durable transition.
/// Consumption and the new unread message are one revision-checked append.
pub(super) async fn elapsed(ctx: &BackendContext<'_>, input: RevisionInput) -> Result<BackendOutcome, RuntimeError> {
    input.validate().map_err(RuntimeError::before_effect)?;
    let denied = || RuntimeError::denied("timer not owned by this admitted callback");
    let at = &ctx.checkpoint.ok_or_else(denied)?.attribution;
    let id = input.id.as_str();
    if input.note.is_some() || at.policy_id != "agent-timer" || at.policy_revision != 1
        || at.run_id != id || at.task_id != "timer_elapsed" || at.attempt_id != ctx.operation.operation_id()
        || at.requestor_principal_id != ctx.caller.principal_id || at.requestor_session_id != ctx.caller.session_id
        || at.requestor_session_genesis != ctx.caller.session_genesis
    { return Err(denied()) }
    ctx.runtime.authorize_nested(ctx.caller, AGENT_DOMAIN, "submit_request").await?;
    let (mut timer, revision) = load(ctx, id)?.ok_or_else(denied)?;
    let scope = private_scope(ctx);
    let controller = AgentController::new(ctx.runtime);
    let (mut ws, _) = controller.load_workstack(&scope, id)?.ok_or_else(denied)?;
    let (turn, _) = TurnFence::load(ctx, &ws)?;
    if revision != input.expected_revision || turn.deadline != ws.budget.deadline_unix_ms
        || !timer.accepts_wake(&turn, *EPOCH, ctx.operation_id, ctx.caller.parent_operation_id(), now_ms())
        || at.agent_id.as_ref() != Some(&timer.agent_id) || at.root_id != timer.root_id
        || !working(&ws) || ws.revision != timer.workstack_revision || ws.root_id != timer.root_id
        || ws.requestor_principal_id != ctx.caller.principal_id || ws.requestor_session_id != ctx.caller.session_id
    { return Err(denied()) }
    let completed = |operation: Uuid| -> Result<bool, RuntimeError> {
        let proof = ctx.runtime.core().recover_operation(
            &operation.to_string(), &ws.requestor_principal_id, &ws.requestor_session_id,
        )?;
        Ok(proof.status == MethodRecoveryStatus::Completed && proof.terminal.is_some()
            && proof.plugin_id.as_deref() == Some(AGENT_DOMAIN))
    };
    if !completed(timer.turn)? || (timer.parent != timer.turn && !completed(timer.parent)?) {
        return Err(RuntimeError::review("timer turn or resume lacks its terminal receipt"));
    }
    let source = controller.message_by_id(&scope, &timer.source).ok_or_else(denied)?;
    if !source.read || source.revision != timer.source_revision || source.agent_id != timer.agent_id
        || source.workstack_id.as_deref() != Some(id) || source.root_id.as_ref() != Some(&ws.root_id)
    { return Err(denied()) }
    let mut updates = Vec::with_capacity(4);
    let expired = ws.budget.deadline_unix_ms <= now_ms()
        || source.budget_share.as_ref().is_some_and(|b| b.deadline_unix_ms <= now_ms());
    if expired {
        ws.lifecycle = WorkstackLifecycle::Failed;
        ws.pending_reasons = vec!["request_budget_exhausted".into()];
        timer.retry = None;
        let mut agent = controller.load_agent(&scope, &timer.agent_id)?.ok_or_else(denied)?;
        let prior = agent.revision;
        agent.open_request_count = agent.open_request_count.saturating_sub(1);
        agent.revision = prior.checked_add(1).ok_or_else(|| refused("agent revision exhausted"))?;
        agent.updated_at_unix_ms = now_ms();
        agent.validate()?;
        updates.push(update(agent_key(&timer.agent_id), Some(prior), agent)?);
    } else {
        if let Some(run) = ws.workflow_refs.iter().find_map(|r| r.strip_prefix("parent_run:")) {
            ctx.runtime.authorize_nested(ctx.caller, "workflows", "get_workflow_run").await?;
            ctx.runtime.workspace().validate_waiting_child(ctx.runtime, ctx.caller, run, &ws)?;
        }
        let agent = controller.load_agent(&scope, &timer.agent_id)?.ok_or_else(denied)?;
        if !agent.accepts_new_messages() || agent.definition_version != timer.definition_version || agent.step_digest != timer.step_digest {
            return Err(RuntimeError::review("timer agent changed before delivery"));
        }
        let mut next = timer.retry.take().unwrap_or_else(|| MessageRecord {
            kind: AgentMessageKind::Event, sender: "system".into(), text_ref: None,
            payload: json!({"event":"timer_elapsed","source":timer.source,"deadline_unix_ms":timer.deadline_unix_ms}),
            ..source
        });
        AgentController::queue_message(agent, &mut updates, |message_id, sequence, now| {
            next.message_id = message_id;
            next.sequence = sequence;
            next.created_at_unix_ms = now;
            next.revision = 1;
            next.read = false;
            next
        })?;
        ws.pending_reasons.retain(|reason| reason != "waiting_for_named_result");
    }
    timer.status = Status::Elapsed;
    updates.push(update(key(id), Some(revision), timer)?);
    updates.push(change(&mut ws)?);
    append(ctx, updates)?;
    if expired {
        controller.report_child(ctx, id).await?;
    } else {
        controller.drain_request(ctx, id).await?;
    }
    let status = if expired { "deadline_exhausted" } else { "delivered" };
    Ok(outcome(ctx, serde_json::to_value(RecordOutput::available(json!({"status":status}), revision + 1))?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_armed_callback_can_wake_a_settled_turn_at_its_deadline() {
        let epoch = Uuid::from_u128(1);
        let owner = Uuid::from_u128(2);
        let resume = Uuid::from_u128(3);
        let callback = Uuid::from_u128(4);
        let mut turn = TurnFence::default();
        turn.epoch = epoch;
        turn.owner = owner;
        turn.deadline = 2_000;
        let mut timer = Timer {
            status: Status::Armed, epoch, turn: owner, parent: resume, operation: callback,
            workstack_revision: 7, root_id: "workstack:root".into(), agent_id: "builder".into(),
            definition_version: 1, step_digest: None, source: "message:builder:5".into(),
            source_revision: 2, deadline_unix_ms: 1_000, retry: None,
        };
        let parent = resume.to_string();
        let admitted = Some(parent.as_str());
        assert!(!timer.accepts_wake(&turn, epoch, callback, admitted, 999));
        assert!(timer.accepts_wake(&turn, epoch, callback, admitted, 1_000));

        // The persisted turn and timer still agree with each other after a restart.
        assert!(!timer.accepts_wake(&turn, Uuid::from_u128(5), callback, admitted, 1_001));
        assert!(!timer.accepts_wake(&turn, epoch, callback, None, 1_001));
        assert!(!timer.accepts_wake(&turn, epoch, owner, admitted, 1_001));
        turn.in_flight = true;
        assert!(!timer.accepts_wake(&turn, epoch, callback, admitted, 1_001));
        turn.in_flight = false;
        turn.owner = resume;
        assert!(!timer.accepts_wake(&turn, epoch, callback, admitted, 1_001));
        turn.owner = owner;
        timer.status = Status::Elapsed;
        assert!(!timer.accepts_wake(&turn, epoch, callback, admitted, 1_001));
    }
}
