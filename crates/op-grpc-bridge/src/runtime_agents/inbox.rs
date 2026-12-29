//! A wake borrows the admitted mutation, never an identity from another inbox.
//! The durable records are the queue. Locks exist only for competing turns.
use super::*;
use std::sync::{LazyLock, Mutex, Weak};
use tokio::sync::{Mutex as AsyncMutex, OwnedMutexGuard};

mod checkpoint;
pub(super) use checkpoint::pending_checkpoint;
mod workflow;
pub(crate) use workflow::workflow_changed;

pub(super) static EPOCH: LazyLock<Uuid> = LazyLock::new(Uuid::new_v4);
static CONSUMERS: Mutex<BTreeMap<String, Weak<AsyncMutex<()>>>> = Mutex::new(BTreeMap::new());

async fn consumer(ctx: &BackendContext<'_>, id: &str) -> Result<OwnedMutexGuard<()>, RuntimeError> {
    let lock = {
        let mut locks = CONSUMERS.lock().map_err(|_| refused("agent inbox ownership lost"))?;
        locks.retain(|_, weak| weak.strong_count() > 0);
        if let Some(lock) = locks.get(id).and_then(Weak::upgrade) {
            lock
        } else {
            let lock = Arc::new(AsyncMutex::new(()));
            locks.insert(id.to_owned(), Arc::downgrade(&lock));
            lock
        }
    };
    if let Ok(guard) = lock.clone().try_lock_owned() {
        return Ok(guard);
    }
    // The current consumer may be trying to get back into Runtime after FUSE.
    ctx.await_mounted_callback(lock.lock_owned()).await
}

pub(super) fn working(ws: &WorkstackRecord) -> bool {
    matches!(ws.lifecycle, WorkstackLifecycle::Led | WorkstackLifecycle::Working | WorkstackLifecycle::Accepted)
}

pub(super) fn update(key: String, expected_revision: Option<u64>, value: impl serde::Serialize) -> Result<OrchestrationRecordUpdate, RuntimeError> {
    Ok(OrchestrationRecordUpdate {
        key, expected_revision,
        value: serde_json::to_value(value).map_err(|e| RuntimeError::before_effect(e.into()))?,
    })
}

pub(super) fn append(ctx: &BackendContext<'_>, updates: Vec<OrchestrationRecordUpdate>) -> Result<(), RuntimeError> {
    let core = ctx.runtime.core();
    let writer = core.orchestration_writer(ctx.operation, AGENT_DOMAIN, &updates[0].key)
        .map_err(RuntimeError::before_effect)?;
    core.orchestration_cas_records(&writer, updates).map_err(RuntimeError::before_effect)?;
    Ok(())
}

pub(super) fn change(ws: &mut WorkstackRecord) -> Result<OrchestrationRecordUpdate, RuntimeError> {
    let revision = ws.revision;
    ws.revision = revision.checked_add(1).ok_or_else(|| refused("request revision exhausted"))?;
    ws.updated_at_unix_ms = now_ms();
    ws.validate().map_err(RuntimeError::before_effect)?;
    update(workstack_key(&ws.workstack_id), Some(revision), ws)
}

pub(super) fn save_request(ctx: &BackendContext<'_>, ws: &mut WorkstackRecord) -> Result<(), RuntimeError> {
    append(ctx, vec![change(ws)?])
}

/// Fence every decision by the exact read message, epoch, budget and workstack.
/// A crash after the decision but before its outcome is never a retry signal.
#[derive(serde::Serialize, serde::Deserialize, Default)]
pub(super) struct TurnFence {
    pub(super) epoch: Uuid,
    pub(super) owner: Uuid,
    steps: u32,
    calls: u32,
    pub(super) deadline: i64,
    pub(super) in_flight: bool,
}

impl TurnFence {
    fn key(ws: &WorkstackRecord) -> String { format!("agent_turn:{}", ws.workstack_id) }

    pub(super) fn load(ctx: &BackendContext<'_>, ws: &WorkstackRecord) -> Result<(Self, Option<u64>), RuntimeError> {
        let record = ctx.runtime.core().orchestration_get(&private_scope(ctx), AGENT_DOMAIN, &Self::key(ws))
            .map_err(RuntimeError::before_effect)?;
        match record {
            None => Ok((Self::default(), None)),
            Some(record) => Ok((parse(&record.value)?, Some(record.revision))),
        }
    }

    pub(super) fn commit(ctx: &BackendContext<'_>, ws: &WorkstackRecord, actions: &[step::StepAction]) -> Result<OrchestrationRecordUpdate, RuntimeError> {
        let calls = actions.iter().filter(|a| matches!(a.kind, AgentActionKind::Call | AgentActionKind::Think | AgentActionKind::Run | AgentActionKind::Improve)).count() as u32;
        Self::charge(ctx, ws, calls)
    }

    pub(super) fn begin_study(ctx: &BackendContext<'_>, ws: &WorkstackRecord) -> Result<(), RuntimeError> {
        append(ctx, vec![Self::charge(ctx, ws, 1)?])?;
        Self::verify(ctx, ws)
    }

    fn charge(ctx: &BackendContext<'_>, ws: &WorkstackRecord, calls: u32) -> Result<OrchestrationRecordUpdate, RuntimeError> {
        let (mut fence, revision) = Self::load(ctx, ws)?;
        if fence.in_flight || fence.steps >= ws.budget.max_transitions.min(MAX_STEPS_PER_REQUEST)
            || ws.budget.deadline_unix_ms <= now_ms() || calls > ws.budget.max_tool_calls.saturating_sub(fence.calls)
        {
            return Err(RuntimeError::review("agent request is fenced or out of budget"));
        }
        fence.steps += 1;
        fence.calls += calls;
        fence.deadline = ws.budget.deadline_unix_ms;
        fence.owner = ctx.operation_id;
        fence.epoch = *EPOCH;
        fence.in_flight = calls > 0;
        update(Self::key(ws), revision, fence)
    }

    pub(super) fn verify(ctx: &BackendContext<'_>, ws: &WorkstackRecord) -> Result<(), RuntimeError> {
        let (fence, _) = Self::load(ctx, ws)?;
        if !fence.in_flight || fence.owner != ctx.operation_id || fence.epoch != *EPOCH
            || fence.deadline <= now_ms() || !working(ws)
        {
            return Err(RuntimeError::review("stale agent continuation"));
        }
        Ok(())
    }

    pub(super) fn settle(ctx: &BackendContext<'_>, ws: &WorkstackRecord) -> Result<(), RuntimeError> {
        let (mut fence, revision) = Self::load(ctx, ws)?;
        if !fence.in_flight { return Ok(()) }
        if fence.owner != ctx.operation_id || fence.epoch != *EPOCH || fence.deadline <= now_ms() {
            return Err(RuntimeError::review("agent outcome needs reconciliation"));
        }
        fence.in_flight = false;
        append(ctx, vec![update(Self::key(ws), revision, fence)?])
    }
}

pub(crate) async fn after_commit(ctx: &BackendContext<'_>, method: &str, result: &Value) {
    let controller = AgentController::new(ctx.runtime);
    let outcome = match method {
        "sync_component_owners" => controller.graph_messages(ctx).await,
        "record_chat_turn" => controller.after_chat_turn(ctx).await,
        "release_agent" if result["outcome"] == "available" => {
            let Some(id) = result["agent"]["agent_id"].as_str() else { return };
            controller.release_messages(ctx, id).await
        }
        "resume_workstack" | "resume_checkpoint" | "submit_request" if result["outcome"] == "available" => {
            let Some(id) = result["workstack_id"].as_str() else { return };
            // Submission already served its own request before publishing its summary.
            // Do not retry a refused step under the same authorization.
            if method == "submit_request" {
                controller.report_child(ctx, id).await
            } else {
                controller.drain_request(ctx, id).await
            }
        }
        _ => return,
    };
    if let Err(error) = outcome {
        tracing::warn!(%error, method, "agent wake stopped; committed decisions retained");
    }
}

impl AgentController<'_> {
    pub(super) fn queue_notice(
        &self, ctx: &BackendContext<'_>, id: &str, ws: Option<&WorkstackRecord>,
        kind: AgentMessageKind, sender: &str, payload: Value, updates: &mut Vec<OrchestrationRecordUpdate>,
    ) -> Result<MessageRecord, RuntimeError> {
        let mut agent = self.load_agent(&private_scope(ctx), id)?.ok_or_else(|| refused("notice recipient not found"))?;
        if kind == AgentMessageKind::Request {
            agent.open_request_count = agent.open_request_count.checked_add(1)
                .ok_or_else(|| refused("agent request count exhausted"))?;
        }
        Self::queue_message(agent, updates, |message_id, sequence, now| MessageRecord {
            message_id, agent_id: id.into(), sequence, sender: sender.into(),
            kind, workstack_id: ws.map(|v| v.workstack_id.clone()), root_id: ws.map(|v| v.root_id.clone()),
            budget_share: ws.map(|v| v.budget.clone()), scope: ws.map(|v| MessageScope {
                project_id: v.intent.project_id.clone(), resources: v.intent.resources.clone(), read_only: v.intent.read_only,
            }),
            evidence_wanted: ws.map(|v| v.intent.success_evidence.clone()).unwrap_or_default(),
            text_ref: None, payload, reply_to: None,
            receipts: ws.into_iter().flat_map(|w| w.evidence.iter().map(|e| e.reference.clone())).collect(),
            missing_evidence: Vec::new(), depth: 0, read: false, created_at_unix_ms: now, revision: 1,
        })
    }

    /// The caller includes the new message and sequence in its own CAS. A
    /// timeout continues an existing request, so it does not open another.
    pub(super) fn queue_message(
        mut agent: AgentRecord, updates: &mut Vec<OrchestrationRecordUpdate>,
        build: impl FnOnce(String, u64, i64) -> MessageRecord,
    ) -> Result<MessageRecord, RuntimeError> {
        let revision = agent.revision;
        let sequence = agent.next_message_sequence;
        agent.next_message_sequence = sequence.checked_add(1).ok_or_else(|| refused("agent sequence exhausted"))?;
        agent.revision = revision.checked_add(1).ok_or_else(|| refused("agent revision exhausted"))?;
        agent.updated_at_unix_ms = now_ms();
        let message = build(format!("message:{}:{sequence}", agent.agent_id), sequence, agent.updated_at_unix_ms);
        message.validate()?;
        agent.validate()?;
        updates.push(update(agent_key(&agent.agent_id), Some(revision), agent)?);
        updates.push(update(message_key(&message.agent_id, sequence), None, &message)?);
        Ok(message)
    }

    pub(super) fn enqueue_component_event(
        &self, ctx: &BackendContext<'_>, id: &str, kind: AgentMessageKind,
        key: String, revision: u64, owner: Value,
    ) -> Result<(), RuntimeError> {
        let mut updates = Vec::with_capacity(3);
        let payload = json!({"component_id":owner["component_id"], "digest":owner["digest"], "kind":owner["kind"]});
        updates.push(OrchestrationRecordUpdate {key, expected_revision: Some(revision), value: owner});
        self.queue_notice(ctx, id, None, kind, "system", payload, &mut updates)?;
        append(ctx, updates)
    }

    async fn release_messages(&self, ctx: &BackendContext<'_>, id: &str) -> Result<(), RuntimeError> {
        let mut seen = BTreeSet::new();
        for message in self.core().unread_agent_messages(&private_scope(ctx), Some(id), None).map_err(RuntimeError::before_effect)? {
            if let Some(ws) = message.workstack_id {
                if seen.insert(ws.clone()) { self.drain_request(ctx, &ws).await?; }
            } else if message.kind == AgentMessageKind::ComponentChanged {
                ctx.runtime.authorize_nested(ctx.caller, AGENT_DOMAIN, "sync_component_owners").await?;
                self.notice(ctx, message, None).await?;
            }
        }
        Ok(())
    }

    async fn graph_messages(&self, ctx: &BackendContext<'_>) -> Result<(), RuntimeError> {
        for message in self.core().unread_agent_messages(&private_scope(ctx), None, None).map_err(RuntimeError::before_effect)? {
            if message.workstack_id.is_none() && message.kind == AgentMessageKind::ComponentChanged {
                if let Err(error) = self.notice(ctx, message, None).await {
                    tracing::warn!(%error, "component notice retained for its owner");
                }
            }
        }
        Ok(())
    }

    /// One unit is one committed controller transition (including a fenced
    /// study) on this workstack. All participants use this same turn fence.
    /// Reservations establish completeness only; they never supply the unit.
    /// A workflow has its own execution graph and cannot be measured here.
    pub(super) fn root_work_units(&self, ctx: &BackendContext<'_>, ws: &WorkstackRecord) -> Result<Option<u64>, RuntimeError> {
        if ws.workstack_id != ws.root_id || ws.lead_agent_id.is_none() || ws.depth != 0
            || ws.requestor_principal_id != ctx.caller.principal_id || ws.requestor_session_id != ctx.caller.session_id
            || !ws.workflow_refs.is_empty() || ws.evidence.is_empty()
            || ws.ask_refs.len() != ws.agents_asked.len()
            || ws.ask_refs.len() + 1 != usize::from(ws.expansion_count)
            || ws.evidence.iter().any(|e| e.digest.is_none() || e.reference.is_empty())
        {
            return Ok(None);
        }
        match ws.lifecycle {
            WorkstackLifecycle::Satisfied if ws.result.is_some() && ws.evidence.iter().all(|e| e.satisfied) => {}
            WorkstackLifecycle::Failed if ws.evidence.iter().any(|e| !e.satisfied) => {}
            _ => return Ok(None),
        }
        let scope = private_scope(ctx);
        let Some((current, _)) = self.load_workstack(&scope, &ws.workstack_id)? else { return Ok(None) };
        if current.revision != ws.revision || current.lifecycle != ws.lifecycle || current.lead_agent_id != ws.lead_agent_id {
            return Ok(None);
        }
        let (fence, revision) = TurnFence::load(ctx, ws)?;
        if revision.is_none() || fence.in_flight || fence.steps == 0
            || fence.steps > ws.budget.max_transitions.min(MAX_STEPS_PER_REQUEST)
            || fence.calls > ws.budget.max_tool_calls || fence.deadline != ws.budget.deadline_unix_ms
        {
            return Ok(None);
        }
        // Unanswered fan-out (including early quorum) is incomplete. A
        // participant without a settled, attributed reply is not a cheap win.
        for (reference, id) in ws.ask_refs.iter().zip(&ws.agents_asked) {
            let Some(child) = self.message_by_id(&scope, reference) else { return Ok(None) };
            if !child.read || child.agent_id != *id || child.kind != AgentMessageKind::Request
                || child.root_id.as_ref() != Some(&ws.root_id) || child.workstack_id.as_ref() != Some(&ws.workstack_id)
                || !ws.replies.iter().any(|reply| reply.agent_id == *id)
            {
                return Ok(None);
            }
        }
        let Some(view) = self.runtime.chat().episode_store()
            .get_orchestration_budget(&Self::orchestration_scope(ctx.caller), &ws.root_id)?
        else { return Ok(None) };
        let Some(domain) = view.per_domain.get(AGENT_DOMAIN) else { return Ok(None) };
        // The root itself is the first expansion. Each expansion reserves
        // one ask plus one task, irrespective of how many steps it performs.
        let count = u32::from(ws.expansion_count);
        if view.root_id != ws.root_id || view.reserved_asks_tasks_nodes != 0 || view.per_domain.len() != 1
            || domain.reserved != 0 || domain.nodes != 0 || domain.asks != count || domain.tasks != count
            || domain.committed != count * 2 || view.total_asks_tasks_nodes != domain.committed
        {
            return Ok(None);
        }
        Ok(Some(u64::from(fence.steps)))
    }
    pub(super) async fn report_child(&self, ctx: &BackendContext<'_>, id: &str) -> Result<(), RuntimeError> {
        let Some((ws, _)) = self.load_workstack(&private_scope(ctx), id)? else { return Ok(()) };
        // A fast workflow may publish its wake before its start receipt has
        // linked it to the request. Reconcile that revision, never start it again.
        if (working(&ws) || ws.lifecycle == WorkstackLifecycle::Blocked)
            && ctx.checkpoint_target.method != "workflow_changed"
            && let Some(run) = ws.workflow_refs.iter().find_map(|r| r.strip_prefix("run:"))
            && !ws.evidence.iter().any(|e| e.kind == "workflow_terminal")
        {
            let caller = ctx.caller.for_background();
            let current = workflow::run(ctx.runtime, &caller, run)?;
            if current.spec.workstack_id.as_deref() == Some(id) && current.spec.root_id == ws.root_id
                && (current.status.terminal() || !current.ready_nodes.is_empty())
            {
                ctx.await_mounted_callback(workflow_changed(ctx.runtime, &caller, run)).await??;
            }
        }
        if ws.is_terminal() && let Some(run) = ws.workflow_refs.iter().find_map(|r| r.strip_prefix("parent_run:")) {
            let caller = ctx.caller.for_background();
            ctx.await_mounted_callback(ctx.runtime.workspace().workflow_child_changed(ctx.runtime, &caller, run, id)).await??;
        }
        Ok(())
    }

    pub(super) async fn drain_request(&self, ctx: &BackendContext<'_>, id: &str) -> Result<(), RuntimeError> {
        let scope = private_scope(ctx);
        let mut served = BTreeSet::new();
        let mut follow = None;
        for _ in 0..MAX_STEPS_PER_REQUEST {
            let message = match follow.take() {
                Some(m) => m,
                None => {
                    let Some(m) = self.core().unread_agent_messages(&scope, None, Some(id))
                        .map_err(RuntimeError::before_effect)?.into_iter().next() else { break };
                    m
                }
            };
            let _guard = consumer(ctx, &message.agent_id).await?;
            ctx.runtime.authorize_nested(ctx.caller, AGENT_DOMAIN, "submit_request").await?;
            let Some((mut ws, _)) = self.load_workstack(&scope, id)? else { break };
            if !working(&ws) { break }
            if ws.requestor_principal_id != ctx.caller.principal_id || ws.requestor_session_id != ctx.caller.session_id
                || message.root_id.as_deref() != Some(ws.root_id.as_str()) || message.workstack_id.as_deref() != Some(id)
            { return Err(RuntimeError::denied("agent request scope changed")) }
            if ctx.checkpoint_target.method != "submit_request"
                && let Some(run) = ws.workflow_refs.iter().find_map(|r| r.strip_prefix("parent_run:"))
            {
                ctx.runtime.authorize_nested(ctx.caller, "workflows", "get_workflow_run").await?;
                ctx.runtime.workspace().validate_waiting_child(ctx.runtime, ctx.caller, run, &ws)?;
            }
            let (fence, _) = TurnFence::load(ctx, &ws)?;
            if fence.in_flight {
                if fence.epoch != *EPOCH || fence.deadline <= now_ms() {
                    ws.lifecycle = WorkstackLifecycle::OutcomeUnknown;
                    ws.pending_reasons = vec!["original_receipt_required".into()];
                    append(ctx, vec![change(&mut ws)?])?;
                }
                break;
            }
            if fence.steps >= ws.budget.max_transitions.min(MAX_STEPS_PER_REQUEST) || ws.budget.deadline_unix_ms <= now_ms() {
                ws.lifecycle = WorkstackLifecycle::NeedsReview;
                ws.pending_reasons = vec!["request_budget_exhausted".into()];
                append(ctx, vec![change(&mut ws)?])?;
                break;
            }
            let Some(current) = self.message_by_id(&scope, &message.message_id) else { break };
            if current != message { continue }
            let Some(mut agent) = self.load_agent(&scope, &message.agent_id)? else { break };
            if !agent.accepts_new_messages() || agent.agent_id == "search" { break }
            let store = self.runtime.chat().episode_store().clone();
            let owner_id = format!("turn:{}:{}", ctx.operation_id, message.sequence);
            // Subscribe before checking capacity. A release in the gap between
            // a declined reservation and awaiting it must not be lost.
            let available = AGENT_AVAILABLE.notified();
            if store.try_acquire_orchestration_slot("agent", &owner_id, 300)
                .map_err(|e| RuntimeError::review(format!("agent lease unavailable: {e}")))?.is_none()
            {
                if message.kind == AgentMessageKind::Request && !message.read && ws.intent.read_only
                    && message.payload.get("operation_pin").is_none() && message.payload.get("workflow_id").is_none()
                    && ws.evidence.is_empty() && ws.agents_asked.is_empty() && ws.workflow_refs.is_empty()
                    && ws.result.is_none() && message.receipts.is_empty() && message.depth == 0
                    && ws.lead_agent_id.as_deref() == Some(message.agent_id.as_str())
                {
                    self.queue_question_failure(ctx, &ws, &message, step::QuestionError::Busy)?;
                } else {
                    follow = Some(message);
                }
                drop(_guard);
                let remaining = ws.budget.deadline_unix_ms.saturating_sub(now_ms()).max(0) as u64;
                let wake = tokio::time::timeout(std::time::Duration::from_millis(remaining), available);
                if ctx.await_mounted_callback(wake).await?.is_err() {
                    if let Some((mut current, _)) = self.load_workstack(&scope, id)? && working(&current)
                        && current.budget.deadline_unix_ms <= now_ms()
                        && !TurnFence::load(ctx, &current)?.0.in_flight
                    {
                        current.lifecycle = WorkstackLifecycle::NeedsReview;
                        current.pending_reasons = vec!["capacity_deadline".into()];
                        save_request(ctx, &mut current)?;
                    }
                    break;
                }
                continue;
            }
            let _slot = OrchestrationSlotGuard { store, kind: "agent".into(), owner_id };
            served.insert(agent.agent_id.clone());
            let result = async {
                if message.payload["definition_version"].as_u64().is_some_and(|version| version != agent.definition_version) {
                    return Err(RuntimeError::review("message refers to a superseded definition"));
                }
                if message.kind == AgentMessageKind::Request && !message.read
                    && let Some(component) = ws.component_id.as_ref().filter(|id| agent.components.contains(id))
                        .or_else(|| agent.components.first())
                {
                    self.study_component_for_agent(ctx, &agent.agent_id, component, Some(id)).await?;
                    let pinned = agent.definition_version;
                    agent = self.load_agent(&scope, &message.agent_id)?.ok_or_else(|| refused("agent no longer available"))?;
                    if !agent.accepts_new_messages() || pinned != agent.definition_version {
                        return Err(RuntimeError::review("agent changed during study"));
                    }
                    let Some((latest, _)) = self.load_workstack(&scope, id)? else { return Ok(None) };
                    if !working(&latest) { return Ok(None) }
                    ws = latest;
                }
                self.process_queued_message(ctx, &agent, &message, &ws).await
            }.await;
            match result {
                Ok(Some(_)) => {},
                Ok(None) => break,
                Err(error) => {
                    let (fence, _) = TurnFence::load(ctx, &ws)?;
                    if let Some((mut current, _)) = self.load_workstack(&scope, id)? && working(&current) {
                        if fence.in_flight && fence.owner == ctx.operation_id {
                            current.lifecycle = WorkstackLifecycle::OutcomeUnknown;
                            current.pending_reasons = vec!["original_receipt_required".into()];
                        } else if current.revision == ws.revision {
                            current.lifecycle = WorkstackLifecycle::NeedsReview;
                            current.pending_reasons = vec!["unread_step_refused".into()];
                        } else { break }
                        append(ctx, vec![change(&mut current)?])?;
                    }
                    tracing::warn!(%error, "agent turn stopped without retry");
                    break;
                }
            }
            let Some((mut ws, _)) = self.load_workstack(&scope, id)? else { break };
            if !working(&ws) { break }
            let Some(current) = self.load_agent(&scope, &agent.agent_id)? else { break };
            if ws.pending_reasons.is_empty() && !current.last_actions.is_empty()
                && current.last_actions.iter().all(|a| matches!(a.kind, AgentActionKind::Study | AgentActionKind::Call | AgentActionKind::Think))
            {
                if message.revision >= u64::from(MAX_STEPS_PER_MESSAGE) {
                    ws.lifecycle = WorkstackLifecycle::NeedsReview;
                    ws.pending_reasons = vec!["message_step_limit".into()];
                    append(ctx, vec![change(&mut ws)?])?;
                    break;
                }
                follow = self.message_by_id(&scope, &message.message_id);
            }
        }
        if let Some((ws, _)) = self.load_workstack(&scope, id)? {
            if ws.is_terminal() || ws.lifecycle == WorkstackLifecycle::NeedsReview {
                self.observe_lead_choice(ctx, &scope, &ws).await?;
            }
            if !ws.intent.resources.is_empty()
                && !matches!(ws.lifecycle, WorkstackLifecycle::OutcomeUnknown | WorkstackLifecycle::Interrupted | WorkstackLifecycle::Cancelled | WorkstackLifecycle::Paused)
            {
                for agent in served {
                    if let Err(error) = self.improve_if_due(ctx, &agent, &ws).await {
                        tracing::warn!(%error, "agent improvement was not recorded");
                    }
                }
            }
        }
        timer::arm(ctx, id)?;
        if ctx.checkpoint_target.method != "submit_request" { self.report_child(ctx, id).await?; }
        Ok(())
    }
}
