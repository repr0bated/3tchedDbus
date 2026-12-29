//! A workflow notifies its own requester's mounted agent endpoint. A caller
//! supplies only a locator; lead, scope, revision and ready nodes come from core.
use super::*;
use op_agents::object_graph::{LeadAgentSelector, WorkflowRun, WorkflowRunStatus};

pub(super) fn run(runtime: &Runtime, caller: &VerifiedCaller, id: &str) -> Result<WorkflowRun, RuntimeError> {
    let record = runtime.core().orchestration_get(&caller.private_scope(), "workflows", &format!("run:{id}"))?
        .ok_or_else(|| RuntimeError::denied("workflow run is unavailable"))?;
    let run: WorkflowRun = parse(&record.value)?;
    let owner = &run.spec.requestor;
    if run.run_id != id || run.spec.run_id != id || run.revision != record.revision
        || owner.principal_id != caller.principal_id || owner.session_id != caller.session_id
        || owner.session_genesis != caller.session_genesis
    {
        return Err(RuntimeError::denied("workflow owner or version changed"));
    }
    Ok(run)
}

pub(crate) async fn workflow_changed(runtime: &Runtime, caller: &VerifiedCaller, id: &str) -> Result<(), RuntimeError> {
    runtime.authorize_nested(caller, "workflows", "get_workflow_run").await?;
    let current = run(runtime, caller, id)?;
    let args = json!({"id": id});
    let operation = Uuid::new_v4();
    let checkpoint = runtime.workspace().agent_wake_checkpoint(caller, id, &current.spec.root_id, operation, &args)?;
    runtime.invoke_fuse_with_checkpoint(caller, AGENT_DOMAIN, "workflow_changed", args, operation, checkpoint).await?;
    Ok(())
}

impl AgentController<'_> {
    pub(in crate::runtime_agents) fn validate_workflow_request(&self, ctx: &BackendContext<'_>, link: &WorkflowNodeLink, input: &SubmitIntentInput) -> Result<(), RuntimeError> {
        let agent = input.agent_id.as_deref().ok_or_else(|| RuntimeError::denied("workflow task requires a pinned agent"))?;
        let at = &ctx.checkpoint.ok_or_else(|| RuntimeError::denied("workflow checkpoint required"))?.attribution;
        if input.component_id.is_some() || input.operation.as_ref().is_some_and(|op| op.plugin_id == "workflows")
            || at.policy_id != "workflow-object-graph" || at.policy_revision != 1 || at.run_id != link.run_id
            || at.task_id != link.task_id || at.attempt_id != link.attempt_id || at.root_id != link.root_id
            || at.agent_id.as_deref() != Some(agent) || at.requestor_principal_id != ctx.caller.principal_id
            || at.requestor_session_id != ctx.caller.session_id || at.requestor_session_genesis != ctx.caller.session_genesis
            || at.executor_principal_id != ctx.caller.principal_id || at.executor_session_id != ctx.caller.session_id
            || at.executor_session_genesis != ctx.caller.session_genesis
        {
            return Err(RuntimeError::denied("agent request differs from the original workflow task"));
        }
        ctx.runtime.workspace().validate_agent_node(ctx, link, agent, &input.intent)
    }

    pub(in crate::runtime_agents) async fn workflow_event(&self, ctx: &BackendContext<'_>, input: IdInput) -> Result<BackendOutcome, RuntimeError> {
        input.validate().map_err(RuntimeError::before_effect)?;
        let at = &ctx.checkpoint.ok_or_else(|| RuntimeError::denied("workflow wake requires the admitted owner"))?.attribution;
        if at.policy_id != "workflow-object-graph" || at.policy_revision != 1 || at.task_id != "workflow_changed"
            || at.run_id != input.id || at.attempt_id != ctx.operation.operation_id()
            || at.requestor_principal_id != ctx.caller.principal_id || at.requestor_session_id != ctx.caller.session_id
            || at.requestor_session_genesis != ctx.caller.session_genesis
        { return Err(RuntimeError::denied("workflow wake attribution changed")); }
        ctx.runtime.authorize_nested(ctx.caller, "workflows", "get_workflow_run").await?;
        let current = run(self.runtime, ctx.caller, &input.id)?;
        if at.root_id != current.spec.root_id { return Err(RuntimeError::denied("workflow root changed")) }
        let status = if current.status.terminal() {
            self.finish_workflow(ctx, &current).await?;
            "terminal"
        } else if current.status == WorkflowRunStatus::NeedsReview && !current.ready_nodes.is_empty() {
            ctx.runtime.authorize_nested(ctx.caller, "workflows", "run_workflow_node").await?;
            self.wake_lead(ctx, &current).await?;
            "offered"
        } else { "waiting" };
        Ok(outcome(ctx, json!({"outcome":"available", "revision":current.revision,"record":{"status":status},"reason":null})))
    }

    async fn wake_lead(&self, ctx: &BackendContext<'_>, current: &WorkflowRun) -> Result<(), RuntimeError> {
        let LeadAgentSelector::Explicit {agent_id} = &current.spec.lead_agent else {
            return Err(RuntimeError::denied("workflow lead is not pinned"));
        };
        let scope = private_scope(ctx);
        if let Some(id) = &current.spec.workstack_id {
            let (ws, _) = self.load_workstack(&scope, id)?.ok_or_else(|| refused("workflow parent disappeared"))?;
            if ws.root_id != current.spec.root_id || !ws.workflow_refs.contains(&format!("run:{}", current.run_id))
                || (!working(&ws) && ws.lifecycle != WorkstackLifecycle::Blocked) || ws.budget.deadline_unix_ms <= now_ms() {
                return Err(RuntimeError::denied("workflow parent is not active"));
            }
        }
        self.ensure_builtins_if_agent(ctx.operation, agent_id)?;
        let key = format!("workflow_wake:{}", current.run_id);
        let prior = self.core().orchestration_get(&scope, AGENT_DOMAIN, &key)?;
        let message = if let Some(row) = prior.as_ref().filter(|row| row.value["revision"].as_u64().is_some_and(|v| v >= current.revision)) {
            let Some(message) = row.value["message_id"].as_str().and_then(|id| self.message_by_id(&scope, id)) else { return Ok(()) };
            if message.read || row.value["revision"] != current.revision { return Ok(()) }
            message
        } else {
            let mut updates = Vec::new();
            let message = self.queue_notice(ctx, agent_id, None, AgentMessageKind::Event, "workflow", json!({
                "run_id":current.run_id,"expected_revision":current.revision,
            }), &mut updates)?;
            updates.push(update(key, prior.map(|row| row.revision), json!({
                "revision":current.revision,"message_id":message.message_id,
            }))?);
            append(ctx, updates)?;
            message
        };
        self.notice(ctx, message, Some(current)).await
    }

    async fn finish_workflow(&self, ctx: &BackendContext<'_>, run: &WorkflowRun) -> Result<(), RuntimeError> {
        let Some(id) = &run.spec.workstack_id else { return Ok(()) };
        let scope = private_scope(ctx);
        let Some((mut ws, _)) = self.load_workstack(&scope, id)? else { return Ok(()) };
        if ws.is_terminal() || run.spec.root_id != ws.root_id { return Ok(()) }
        let reference = format!("run:{}", run.run_id);
        if !ws.workflow_refs.contains(&reference) || ws.evidence.iter().any(|e| e.reference == reference) {
            return Ok(())
        }
        let success = run.status == WorkflowRunStatus::Succeeded;
        let mut updates = Vec::new();
        if let Some(start) = ws.evidence.iter_mut().find(|e| e.kind == "workflows.run_workflow") {
            start.satisfied = success;
        }
        ws.evidence.push(EvidenceRef {
            kind: "workflow_terminal".into(), reference, satisfied: success,
            digest: Some(recipes::digest(&(run.revision, run.status, &run.pins))?),
        });
        if success {
            if ws.lifecycle == WorkstackLifecycle::Blocked {
                ws.lifecycle = WorkstackLifecycle::Working;
                ws.pending_reasons.clear();
            }
            let lead = ws.lead_agent_id.as_deref().ok_or_else(|| refused("workflow parent has no lead"))?;
            self.queue_notice(ctx, lead, Some(&ws), AgentMessageKind::Reply, "workflow",
                json!({"run_id":run.run_id, "status":run.status}), &mut updates)?;
        } else {
            ws.lifecycle = match run.status {
                WorkflowRunStatus::Interrupted => WorkstackLifecycle::Interrupted,
                WorkflowRunStatus::OutcomeUnknown => WorkstackLifecycle::OutcomeUnknown,
                WorkflowRunStatus::Cancelled => WorkstackLifecycle::Cancelled,
                _ => WorkstackLifecycle::Failed,
            };
            ws.pending_reasons = vec!["workflow_did_not_succeed".into()];
        }
        updates.push(change(&mut ws)?);
        append(ctx, updates)?;
        if working(&ws) || ws.is_terminal() { self.drain_request(ctx, id).await?; }
        Ok(())
    }

    /// Run a graph notice with only local study facts, or a workflow lead
    /// notice with only ready-node facts. Neither gets a role operation table.
    pub(super) async fn notice(&self, ctx: &BackendContext<'_>, mut message: MessageRecord, workflow: Option<&WorkflowRun>) -> Result<(), RuntimeError> {
        let scope = private_scope(ctx);
        let _guard = consumer(ctx, &message.agent_id).await?;
        if message.read || self.message_by_id(&scope, &message.message_id).as_ref() != Some(&message) { return Ok(()) }
        let mut budget = min_budget()?;
        budget.max_tool_calls = u32::from(workflow.is_some());
        let mut facts = FactsBuilder::new(now_ms(), &budget, 1);
        let mut form = StepMessage { sequence: message.sequence, kind_code: improvement::message_kind_code(message.kind),
            budget_transitions: 1, budget_tool_calls: budget.max_tool_calls, budget_cost_microunits: 1,
            deadline_unix_ms: budget.deadline_unix_ms, ..StepMessage::default() };
        let component = message.payload["component_id"].as_str();
        if let Some(workflow) = workflow {
            if run(self.runtime, ctx.caller, &workflow.run_id)?.revision != workflow.revision { return Ok(()) }
            form.kind_code = improvement::message_kind_code(AgentMessageKind::Request);
            for id in &workflow.ready_nodes {
                facts.offer_ready_node(&workflow.run_id, id).map_err(|e| refused(e.to_string()))?;
            }
        } else {
            ctx.runtime.authorize_nested(ctx.caller, AGENT_DOMAIN, "sync_component_owners").await?;
            let component = component.ok_or_else(|| refused("missing component for notice"))?;
            if self.owner_of(&scope, component)?.as_deref() != Some(message.agent_id.as_str()) { return Err(refused("component owner changed")) }
            facts.offer_component(component, true, message.kind == AgentMessageKind::ComponentChanged).map_err(|e| refused(e.to_string()))?;
            form.flags = step::MSG_FLAG_OWNED_COMPONENT;
            if message.kind == AgentMessageKind::ComponentChanged { form.flags |= step::MSG_FLAG_NEEDS_STUDY; }
        }
        let Some(mut agent) = self.load_agent(&scope, &message.agent_id)? else { return Ok(()) };
        if !agent.accepts_new_messages() || agent.agent_id == "search" { return Ok(()) }
        let _slot = self.acquire_slot("agent", &format!("notice:{}:{}", ctx.operation_id, message.sequence), 300)?;
        let digest = agent.pinned_step().unwrap_or(runtime_step::BASE_STEP_DIGEST).to_owned();
        let admitted = runtime_step::load_admitted_step(self.runtime, &digest)?;
        let state_key = agent_state_key(&agent.agent_id);
        let state = self.core().orchestration_get(&scope, AGENT_DOMAIN, &state_key)?;
        let prior = if let Some(row) = &state {
            let saved: AgentState = parse(&row.value)?;
            saved.validate()?;
            StepState::decode(&decode_hex_exact(&saved.state_hex, AGENT_STATE_BYTES)?).map_err(|e| refused(e.to_string()))?
        } else { StepState::default() };
        let facts = facts.finish();
        let inputs = StepInputs {
            state: prior.encode().map_err(|e| refused(e.to_string()))?,
            message: form.encode().map_err(|e| refused(e.to_string()))?,
            facts: facts.facts.encode().map_err(|e| refused(e.to_string()))?,
        };
        let (status, output) = StepLauncher::default().run(&admitted.bytes, &inputs, None).await?;
        let (next, actions) = StepInputs::decode_outputs(&output)?;
        let answer = step::validate_answer(&next, &actions, &facts, &HostStepPolicy::default()).map_err(|e| refused(e.to_string()))?;
        let selected = if workflow.is_some() {
            let [action] = answer.actions.as_slice() else { return Err(RuntimeError::review("lead did not choose exactly one node")) };
            let Some(step::FactBinding::ReadyNode {node_id, ..}) = facts.binding(action.target) else { return Err(RuntimeError::review("lead did not name a ready node")) };
            if action.kind != AgentActionKind::Run || status != STATUS_DONE { return Err(RuntimeError::review("workflow lead needs review")) }
            Some(node_id)
        } else {
            if status != STATUS_DONE || !answer.actions.iter().all(|a| matches!(a.kind, AgentActionKind::Study | AgentActionKind::Wait | AgentActionKind::Review)) {
                return Err(RuntimeError::review("component notice cannot start an external effect"));
            }
            None
        };
        let agent_revision = agent.revision;
        agent.revision += 1;
        agent.last_input_digest = Some(step::input_digest(&inputs.state, &inputs.message, &inputs.facts).map_err(|e| refused(e.to_string()))?);
        agent.last_actions = step::typed_actions(&answer.actions);
        agent.updated_at_unix_ms = now_ms();
        let message_revision = message.revision;
        message.revision += 1;
        message.read = true;
        let next = AgentState { agent_id: agent.agent_id.clone(), form_version: answer.state.form_version,
            state_hex: hex_encode(&next), digest: sha256_hex(&next), updated_at_unix_ms: now_ms() };
        next.validate()?;
        agent.validate()?;
        append(ctx, vec![
            update(state_key, state.map(|r| r.revision), next)?,
            update(agent_key(&agent.agent_id), Some(agent_revision), &agent)?,
            update(message_key(&agent.agent_id, message.sequence), Some(message_revision), &message)?,
        ])?;
        self.record_step_replay(ctx, &agent.agent_id, agent_revision, &inputs);
        if let (Some(workflow), Some(node_id)) = (workflow, selected) {
            // The chosen node is committed. A same-agent child can now claim
            // its own distinct message without waiting on this notification.
            drop(_slot);
            drop(_guard);
            let args = json!({"run_id":workflow.run_id,"node_id":node_id,"expected_revision":workflow.revision,
                "root_id":workflow.spec.root_id,"workstack_id":workflow.spec.workstack_id});
            let completed = ctx.mounted_workflow("run_workflow_node", args, &agent.agent_id).await?;
            self.append_activity(ctx, &agent.agent_id, AgentActivityKind::CallReceiptLinked, "workflow_node_selected", ActivityDraft {
                run_id: Some(workflow.run_id.clone()), operation_id: Some(completed.receipt.operation_id),
                message_id: Some(message.message_id), ..ActivityDraft::default()
            })?;
        } else if message.kind == AgentMessageKind::ComponentChanged && let Some(component) = component {
            self.study_component_for_agent(ctx, &agent.agent_id, component, None).await?;
        }
        Ok(())
    }
}
