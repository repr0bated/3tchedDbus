//! An approval is a decision about one pending plan, not an execution token.
//! Only a pre-dispatch confirmation may carry an operation into a new message.
use super::*;
use op_plugins::state_plugins::agents_plugin::CONTROL_CAPABILITY;

fn key(id: &str) -> String { format!("checkpoint:{id}") }

fn pending(ws: &WorkstackRecord, agent: &AgentRecord, message: &MessageRecord, id: String) -> Result<PendingCheckpointRecord, RuntimeError> {
    let approval = ws.pending_reasons.iter().any(|r| r == "operation_confirmation_required");
    let checkpoint = PendingCheckpointRecord {
        checkpoint_id: id, domain: AGENT_DOMAIN.into(), run_id: ws.workstack_id.clone(),
        task_or_node_id: message.message_id.clone(), revision: 1,
        kind: if approval { "approval" } else { "input" }.into(),
        response_schema: if approval { json!({"type":"null"}) } else {
            json!({"type":"object", "additionalProperties":false, "required":["answer"],
                "properties":{"answer":{"type":"string","minLength":1,"maxLength":2048}}})
        },
        pending_plan_hash: recipes::digest(&(ws, &agent.agent_id, agent.definition_version, &agent.step_digest, agent.status))?,
        arguments_hash: recipes::digest(message)?,
        requester_scope: Some(json!({"scope":"current_requester"})),
        executor_delegation_ref: message.payload["operation_pin"].as_str().map(str::to_owned),
        approver_capability: CONTROL_CAPABILITY.into(),
        prior_receipts: ws.evidence.iter().map(|e| e.reference.clone()).collect(), consumed: false,
    };
    checkpoint.validate()?;
    Ok(checkpoint)
}

pub(in crate::runtime_agents) fn pending_checkpoint(ws: &WorkstackRecord, agent: &AgentRecord, message: &MessageRecord) -> Result<OrchestrationRecordUpdate, RuntimeError> {
    let checkpoint = pending(ws, agent, message, Uuid::new_v4().to_string())?;
    update(key(&checkpoint.checkpoint_id), None, checkpoint)
}

impl AgentController<'_> {
    pub(in crate::runtime_agents) async fn resume_agent_checkpoint(&self, ctx: &BackendContext<'_>, input: ResumeCheckpointInput) -> Result<BackendOutcome, RuntimeError> {
        input.validate().map_err(RuntimeError::before_effect)?;
        let scope = private_scope(ctx);
        let key = key(&input.checkpoint_id);
        let row = self.core().orchestration_get(&scope, AGENT_DOMAIN, &key)?
            .ok_or_else(|| RuntimeError::denied("checkpoint is not available"))?;
        let mut checkpoint: PendingCheckpointRecord = parse(&row.value)?;
        checkpoint.validate()?;
        if checkpoint.consumed || row.revision != input.expected_revision || row.revision != checkpoint.revision
            || checkpoint.checkpoint_id != input.checkpoint_id || checkpoint.domain != AGENT_DOMAIN
            || checkpoint.approver_capability != CONTROL_CAPABILITY
        { return Err(RuntimeError::denied("checkpoint is stale or no longer pending")) }
        ctx.runtime.require_capability(ctx.caller, &checkpoint.approver_capability).await?;
        let (mut ws, _) = self.load_workstack(&scope, &checkpoint.run_id)?
            .ok_or_else(|| RuntimeError::denied("checkpoint request missing"))?;
        let message = self.message_by_id(&scope, &checkpoint.task_or_node_id)
            .ok_or_else(|| RuntimeError::denied("checkpoint message missing"))?;
        let agent = self.load_agent(&scope, &message.agent_id)?.ok_or_else(|| refused("checkpoint agent unavailable"))?;
        let (fence, _) = TurnFence::load(ctx, &ws)?;
        if ws.requestor_principal_id != ctx.caller.principal_id || ws.requestor_session_id != ctx.caller.session_id
            || ws.lifecycle != WorkstackLifecycle::NeedsReview || !message.read || fence.in_flight
            || message.workstack_id.as_ref() != Some(&ws.workstack_id) || message.root_id.as_ref() != Some(&ws.root_id)
            || checkpoint != pending(&ws, &agent, &message, input.checkpoint_id.clone())?
        { return Err(RuntimeError::denied("pending plan, receipts or requester changed")) }
        let mut updates = Vec::with_capacity(4);
        if input.decision == CheckpointDecision::Cancel && input.response.is_none() {
            ws.lifecycle = WorkstackLifecycle::Cancelled;
            ws.pending_reasons = vec!["checkpoint_cancelled_no_rollback".into()];
        } else {
            ctx.runtime.authorize_nested(ctx.caller, AGENT_DOMAIN, "submit_request").await?;
            if !agent.accepts_new_messages() || ws.budget.deadline_unix_ms <= now_ms()
                || fence.steps >= ws.budget.max_transitions.min(MAX_STEPS_PER_REQUEST)
            { return Err(RuntimeError::review("checkpoint has no available budget or agent")) }
            let payload = match (input.decision, checkpoint.kind.as_str(), input.response) {
                (CheckpointDecision::Approve, "approval", None) => {
                    self.require_owner_person(ctx.caller).await?;
                    if message.depth != 0 || message.kind != AgentMessageKind::Request
                        || message.sender != ctx.caller.principal_id || message.payload.get("_approved_checkpoint").is_some()
                        || ws.lead_agent_id.as_ref() != Some(&agent.agent_id)
                    { return Err(RuntimeError::denied("only an original requested operation may be approved")) }
                    if message.payload.get("operation_pin").is_some() {
                        let op: RequestedOperation = parse(&message.payload["operation"])?;
                        let pinned = self.request_payload(ctx, &agent, &ws.intent, Some(op)).await?;
                        if pinned != message.payload { return Err(RuntimeError::denied("operation binding changed")) }
                    } else if message.payload["workflow_id"].is_string() {
                        ctx.runtime.authorize_nested(ctx.caller, "workflows", "run_workflow").await?;
                    } else { return Err(RuntimeError::denied("approved operation missing")) }
                    let mut payload = message.payload;
                    payload["_approved_checkpoint"] = Value::String(input.checkpoint_id);
                    payload["_approved_by_owner"] = Value::Bool(true);
                    payload
                }
                (CheckpointDecision::Respond, "input", Some(response)) => {
                    let schema = op_state_store::exact_schema::compile_method_schema(&checkpoint.response_schema)
                        .map_err(|error| RuntimeError::before_effect(error.into()))?;
                    if schema.validate(&response).is_err() { return Err(refused("input does not satisfy the pending schema")) }
                    let answer = response["answer"].as_str().filter(|s| !s.trim().is_empty()).ok_or_else(|| refused("a nonempty answer is required"))?;
                    ws.intent.constraints.push(format!("Requester clarification: {answer}"));
                    ws.intent.validate().map_err(RuntimeError::before_effect)?;
                    json!({"definition_version":agent.definition_version,"response_to":input.checkpoint_id})
                }
                _ => return Err(refused("checkpoint kind or response does not match")),
            };
            ws.lifecycle = WorkstackLifecycle::Working;
            ws.pending_reasons.clear();
            self.queue_notice(ctx, &agent.agent_id, Some(&ws), AgentMessageKind::Request,
                &ctx.caller.principal_id, payload, &mut updates)?;
        }
        checkpoint.consumed = true;
        checkpoint.revision += 1;
        updates.push(update(key, Some(row.revision), checkpoint)?);
        updates.push(change(&mut ws)?);
        append(ctx, updates)?;
        Ok(outcome(ctx, serde_json::to_value(self.summarize(&ws)).map_err(|e| RuntimeError::before_effect(e.into()))?))
    }
}
