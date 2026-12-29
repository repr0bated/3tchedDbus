//! Bounded, event-driven workflow execution over the existing episode Cozo for
//! legacy steps and core orchestration records for authored object graphs.
//! No restart replay, no ambient identity, and no retry after uncertainty.
use crate::{
    core::{BackendStateUpdate, BridgeCore, MethodOperation, OrchestrationRecordUpdate, StateScope},
    runtime_agents::AgentController,
    runtime::{
        BackendContext, BackendOutcome, CallCheckpoint, CallClass, CheckpointEvidenceOwner,
        CheckpointPolicy, CheckpointStage, GroundedOutcome, Runtime, RuntimeError, RuntimeResult,
        VerifiedCaller,
    },
};
use anyhow::{Context, Result, bail, ensure};
use op_agents::{
    agent::{AGENT_DOMAIN, AgentRecord, WorkstackLifecycle, WorkstackRecord},
    object_graph as og,
    orchestration::{MethodOutcome, RunSummary, WorkflowNodeLink},
    recipes::IntentSpec,
};
use op_cozo_store::{
    CozoGraphShuttle, EpisodeScope, ObjectGraphEdgeRow, ObjectGraphNodeRow, OrchestrationScope,
    StoredObjectWorkflow, StoredPendingCheckpoint, StoredWorkflowRun, WorkflowActivityRow,
    WorkflowExecutionRecord,
};
use op_execution_tracker::DelegationAttribution;
use op_plugins::state_plugins::{
    cognitive::CatalogRequestOutput,
    cognitive_agents::{self, CatalogAgentMethod, CatalogWorkflowListOutput, CatalogWorkflowValidateOutput},
    ctl_plane_chatbot::{RunAction, RunRecord, RunStatus},
    ctl_plane_chatbot_methods::{CompletedAgentRun, build_completed_agent_run},
    workflows_plugin::*,
};
use op_state_store::method_receipt::MethodExecutionReceipt;
use op_state_store::{PluginSchema, SideEffect};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    sync::{
        Arc, Mutex as StdMutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::sync::{Mutex, Notify, OnceCell, OwnedSemaphorePermit, Semaphore};
use uuid::Uuid;

const DOMAIN: &str = "workflows";
const POLICY_REVISION: u64 = 1;
const MAX_DISCOVERED_NODES: usize = 16_384;
const STEP_TIMEOUT_SECS: u64 = 120;
const MAX_RUN_RECORD_BYTES: usize = 126 * 1024;
const RUN_AGENT_SLOT_TTL_SECONDS: u64 = 86_400;

#[derive(Clone)]
pub(super) struct Workflows {
    inner: Arc<Inner>,
}
struct Inner {
    epoch: String,
    /// 64 total expanded tasks/nodes across all runs and both domains.
    slots: Arc<Semaphore>,
    workers: Semaphore,
    /// Legacy bounded-step executions.
    active: StdMutex<HashMap<String, Arc<Execution>>>,
    /// Authored object-graph runs.
    runs: StdMutex<HashMap<String, Arc<RunExecution>>>,
    reconciled_scopes: StdMutex<HashSet<String>>,
    shutting_down: AtomicBool,
    store: OnceCell<Arc<CozoGraphShuttle>>,
}
struct Execution {
    row: Mutex<WorkflowExecutionRecord>,
    caller: VerifiedCaller,
    started: AtomicBool,
    available: AtomicBool,
    changed: Notify,
    _slot: OwnedSemaphorePermit,
    _shared_slot: SlotGuard,
}
#[derive(Clone)]
struct SingleNodeDispatch {
    node_id: String,
    attempt_id: String,
    operation_id: Option<Uuid>,
}
struct RunExecution {
    run: Mutex<og::WorkflowRun>,
    caller: VerifiedCaller,
    operation: MethodOperation,
    started: AtomicBool,
    available: AtomicBool,
    changed: Notify,
    single: Option<SingleNodeDispatch>,
    _slot: OwnedSemaphorePermit,
    _shared_slot: SlotGuard,
}

struct SlotGuard {
    store: Option<Arc<CozoGraphShuttle>>,
    kind: &'static str,
    owner_id: String,
}
impl SlotGuard {
    fn none() -> Self {
        Self {
            store: None,
            kind: "agent",
            owner_id: String::new(),
        }
    }
    fn acquire(
        store: Arc<CozoGraphShuttle>,
        kind: &'static str,
        owner_id: String,
        ttl_seconds: u64,
    ) -> Result<Self> {
        store.acquire_orchestration_slot(kind, &owner_id, ttl_seconds)?;
        Ok(Self {
            store: Some(store),
            kind,
            owner_id,
        })
    }
}
impl Drop for SlotGuard {
    fn drop(&mut self) {
        if let Some(store) = self.store.take() {
            if let Err(error) = store.release_orchestration_slot(self.kind, &self.owner_id) {
                tracing::warn!(kind = self.kind, owner = %self.owner_id, %error, "orchestration slot release failed; lease expires by ttl");
            } else if self.kind == "agent" {
                crate::runtime_agents::AGENT_AVAILABLE.notify_waiters();
            }
        }
    }
}

struct BudgetGuard {
    store: Option<Arc<CozoGraphShuttle>>,
    scope: OrchestrationScope,
    root_id: String,
    reservation_id: String,
}
impl BudgetGuard {
    fn reserve(
        store: Arc<CozoGraphShuttle>,
        scope: OrchestrationScope,
        root_id: &str,
        reservation_id: &str,
        asks: u32,
        tasks: u32,
        nodes: u32,
    ) -> Result<Self> {
        store.reserve_orchestration_budget(
            &scope,
            root_id,
            "workflows",
            reservation_id,
            asks,
            tasks,
            nodes,
        )?;
        Ok(Self {
            store: Some(store),
            scope,
            root_id: root_id.to_owned(),
            reservation_id: reservation_id.to_owned(),
        })
    }
    fn commit(mut self) {
        if let Some(store) = self.store.take() {
            if let Err(error) = store.commit_orchestration_budget_reservation(
                &self.scope,
                &self.root_id,
                &self.reservation_id,
            ) {
                tracing::warn!(root_id = %self.root_id, reservation = %self.reservation_id, %error, "orchestration budget commit failed; reservation remains counted against the root cap");
            }
        }
    }
}
impl Drop for BudgetGuard {
    fn drop(&mut self) {
        if let Some(store) = self.store.take() {
            if let Err(error) = store.release_orchestration_budget(
                &self.scope,
                &self.root_id,
                &self.reservation_id,
            ) {
                tracing::warn!(root_id = %self.root_id, reservation = %self.reservation_id, %error, "orchestration budget release failed");
            }
        }
    }
}

struct AdmissionGuard {
    owner: Arc<Inner>,
    id: String,
}
impl Drop for AdmissionGuard {
    fn drop(&mut self) {
        let mut active = self
            .owner
            .active
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if active
            .get(&self.id)
            .is_some_and(|execution| !execution.started.load(Ordering::Acquire))
        {
            active.remove(&self.id);
        }
    }
}

struct RunAdmissionGuard {
    owner: Arc<Inner>,
    id: String,
}
impl Drop for RunAdmissionGuard {
    fn drop(&mut self) {
        let mut runs = self
            .owner
            .runs
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if runs
            .get(&self.id)
            .is_some_and(|execution| !execution.started.load(Ordering::Acquire))
        {
            runs.remove(&self.id);
        }
    }
}

pub(super) fn supports(method: &str) -> bool {
    matches!(
        method,
        "query_workflows"
            | "start_workflow"
            | "pause_workflow"
            | "resume_workflow"
            | "cancel_workflow"
            | "discover_nodes"
            | "preview_workflow"
            | "validate_workflow"
            | "create_workflow"
            | "update_workflow"
            | "get_workflow"
            | "list_workflows"
            | "disable_workflow"
            | "run_workflow"
            | "run_workflow_node"
            | "pause_workflow_run"
            | "resume_workflow_run"
            | "cancel_workflow_run"
            | "get_workflow_run"
            | "list_workflow_runs"
            | "list_pending_checkpoints"
            | "resume_checkpoint"
            | "list_workflow_activity"
            | "get_workflow_activity"
    )
}

fn scope(caller: &VerifiedCaller) -> EpisodeScope {
    EpisodeScope {
        principal_id: caller.principal_id.clone(),
        session_id: caller.session_id.clone(),
        session_genesis: caller.session_genesis.clone(),
    }
}
fn state_scope(caller: &VerifiedCaller) -> StateScope {
    StateScope::Private {
        principal_id: caller.principal_id.clone(),
        session_id: caller.session_id.clone(),
    }
}
fn run_scope(caller: &VerifiedCaller) -> og::RunScope {
    og::RunScope {
        principal_id: caller.principal_id.clone(),
        session_id: caller.session_id.clone(),
        session_genesis: caller.session_genesis.clone(),
    }
}
fn terminal(status: &str) -> bool {
    matches!(
        status,
        "succeeded" | "failed" | "cancelled" | "outcome_unknown" | "interrupted"
    )
}
fn status(value: &str) -> Result<WorkflowExecutionStatus> {
    Ok(serde_json::from_value(Value::String(value.into()))?)
}

#[derive(Clone)]
struct WorkflowNodeCheckpoint {
    plugin: String,
    method: String,
    arguments_digest: String,
    attribution: DelegationAttribution,
}

#[async_trait::async_trait]
impl CheckpointEvidenceOwner for WorkflowNodeCheckpoint {
    async fn revalidate_binding(
        &self,
        runtime: &Runtime,
        caller: &VerifiedCaller,
        target: &crate::runtime::CheckpointTarget,
        stage: CheckpointStage,
    ) -> Result<(), RuntimeError> {
        if self.attribution.executor_principal_id != caller.principal_id
            || self.attribution.executor_session_id != caller.session_id
            || self.attribution.executor_session_genesis != caller.session_genesis
        {
            return Err(RuntimeError::denied(
                "workflow node checkpoint executor differs from verified caller",
            ));
        }
        if target.plugin_id != self.plugin || target.method != self.method {
            return Err(RuntimeError::denied(
                "workflow node checkpoint target differs from pinned node",
            ));
        }
        if target.arguments_digest != self.arguments_digest {
            return Err(RuntimeError::denied(
                "workflow node checkpoint arguments differ from pending plan",
            ));
        }
        if stage == CheckpointStage::Preflight
            && self.attribution.policy_id == "workflow-object-graph"
            && !(self.plugin == AGENT_DOMAIN && self.method == "workflow_changed")
        {
            let run = scoped_run(runtime, caller, &self.attribution.run_id)?;
            require_live_graph(runtime, caller, &run).map_err(RuntimeError::before_effect)?;
            if let Some(id) = &run.spec.workstack_id {
                linked_workstack(runtime, caller, id, &run.spec.root_id)?;
            }
            let attempt = run.tasks.iter().find(|task| task.task_id == self.attribution.task_id)
                .and_then(|task| task.attempts.last())
                .ok_or_else(|| RuntimeError::denied("workflow dispatch no longer leased"))?;
            if run.status != og::WorkflowRunStatus::Running
                || attempt.status != og::TaskStatus::Running
                || attempt.attempt_id != self.attribution.attempt_id
                || attempt.lease.owner_epoch != runtime.workspace().workflows.inner.epoch
                || attempt.lease.fence != run.revision
                || attempt.operation_id.as_deref() != Some(target.operation_id.to_string().as_str())
                || attempt.receipt.is_some()
            {
                return Err(RuntimeError::denied("workflow operation lease is stale"));
            }
        }
        Ok(())
    }
    async fn revalidate_provider_binding(
        &self,
        _runtime: &Runtime,
        _caller: &VerifiedCaller,
        _target: &crate::runtime::CheckpointTarget,
        _profile: &op_agents::inference::NativeProviderProfile,
    ) -> Result<(), RuntimeError> {
        Err(RuntimeError::denied(
            "workflow node binding has no provider delegation",
        ))
    }
    async fn capture_completed(
        &self,
        _runtime: &Runtime,
        _caller: &VerifiedCaller,
        target: &crate::runtime::CheckpointTarget,
        _result: &Value,
        receipt: &MethodExecutionReceipt,
    ) -> Result<(), RuntimeError> {
        receipt.validate_attribution(&target.plugin_id, &target.method)?;
        if receipt.operation_id != target.operation_id.to_string() {
            return Err(RuntimeError::unknown(anyhow::anyhow!(
                "workflow node receipt operation differs"
            )));
        }
        Ok(())
    }
    async fn validate_committed_judgment(
        &self,
        _runtime: &Runtime,
        _caller: &VerifiedCaller,
        _target: &crate::runtime::CheckpointTarget,
        _stage: CheckpointStage,
    ) -> Result<(), RuntimeError> {
        Ok(())
    }
    async fn ground_response(
        &self,
        _runtime: &Runtime,
        _caller: &VerifiedCaller,
        target: &crate::runtime::CheckpointTarget,
        _result: &Value,
        receipt: &MethodExecutionReceipt,
    ) -> Result<GroundedOutcome, RuntimeError> {
        receipt.validate_attribution(&target.plugin_id, &target.method)?;
        Ok(GroundedOutcome::Succeeded)
    }
}

fn attribution_for(
    caller: &VerifiedCaller,
    policy_id: &str,
    run_id: &str,
    task_id: &str,
    attempt_id: &str,
    root_id: &str,
    agent_id: Option<String>,
) -> DelegationAttribution {
    DelegationAttribution {
        requestor_principal_id: caller.principal_id.clone(),
        requestor_session_id: caller.session_id.clone(),
        requestor_session_genesis: caller.session_genesis.clone(),
        executor_principal_id: caller.principal_id.clone(),
        executor_session_id: caller.session_id.clone(),
        executor_session_genesis: caller.session_genesis.clone(),
        policy_id: policy_id.to_owned(),
        policy_revision: POLICY_REVISION,
        run_id: run_id.to_owned(),
        task_id: task_id.to_owned(),
        attempt_id: attempt_id.to_owned(),
        root_id: root_id.to_owned(),
        agent_id,
    }
}

fn workflow_checkpoint(
    caller: &VerifiedCaller,
    plugin: &str,
    method: &str,
    arguments: &Value,
    attribution: DelegationAttribution,
) -> Result<CallCheckpoint, RuntimeError> {
    let arguments_digest =
        BridgeCore::method_value_digest(arguments).map_err(RuntimeError::before_effect)?;
    let owner = Arc::new(WorkflowNodeCheckpoint {
        plugin: plugin.to_owned(),
        method: method.to_owned(),
        arguments_digest,
        attribution: attribution.clone(),
    });
    Ok(CallCheckpoint {
        policy: CheckpointPolicy::DeterministicOnly,
        class: CallClass::Ordinary,
        native_agent_alias: None,
        attribution,
        owner,
    })
}

fn origin_lookup(lead: &og::LeadAgentSelector) -> Option<String> {
    match lead {
        og::LeadAgentSelector::Explicit { agent_id } => Some(agent_id.clone()),
        og::LeadAgentSelector::ComponentOwner { component } => Some(component.clone()),
        og::LeadAgentSelector::Malkovich => None,
    }
}

fn orchestration_scope(caller: &VerifiedCaller) -> OrchestrationScope {
    OrchestrationScope {
        principal_id: caller.principal_id.clone(),
        session_id: caller.session_id.clone(),
        session_genesis: caller.session_genesis.clone(),
    }
}

fn discover_agent_nodes(
    ctx: &BackendContext<'_>,
    mut template: og::ObjectNode,
    nodes: &mut Vec<og::ObjectNode>,
) -> Result<(), RuntimeError> {
    let og::ObjectBinding::Operation { method, required_capability } = &template.binding else {
        return Err(RuntimeError::denied("agent submission is not an operation"));
    };
    // These are the only author-controlled inputs. Identity, target, root and
    // attempt linkage are supplied by the controller, never by a port.
    template.input_ports.retain(|port| matches!(port.name.as_str(), "intent" | "text_ref" | "operation"));
    if !template.input_ports.iter().any(|port| port.name == "intent" && port.required) {
        return Err(RuntimeError::denied("sealed agent intent port is missing"));
    }
    template.output_ports.retain(|port| matches!(
        port.name.as_str(), "workstack_id" | "revision" | "lifecycle" | "result" | "evidence"
    ));
    let mut agents = BTreeMap::new();
    let scope = state_scope(ctx.caller);
    let mut cursor = None;
    loop {
        let page = ctx.runtime.core().orchestration_list(
            &scope, AGENT_DOMAIN, "agent:", cursor.as_deref(), 256,
        )?;
        let full = page.len() == 256;
        cursor = page.last().map(|(key, _)| key.clone());
        for (key, record) in page {
            let agent: AgentRecord = serde_json::from_value(record.value)?;
            agent.validate().map_err(RuntimeError::before_effect)?;
            if key != op_agents::agent::agent_key(&agent.agent_id) || agents.len() >= MAX_DISCOVERED_NODES {
                return Err(RuntimeError::denied("agent record key or discovery bound invalid"));
            }
            agents.insert(agent.agent_id.clone(), agent);
        }
        if !full {
            break;
        }
    }
    for (agent, _) in op_agents::agent::builtin_agents() {
        agents.entry(agent.agent_id.clone()).or_insert(agent);
    }
    for agent in agents.into_values().filter(AgentRecord::accepts_new_messages) {
        let mut node = template.clone();
        node.node_id = format!("agent:{}", agent.agent_id);
        node.binding = og::ObjectBinding::AgentRecord {
            agent_id: agent.agent_id,
            definition_version: agent.definition_version,
            method: method.clone(),
            required_capability: required_capability.clone(),
        };
        nodes.push(node);
    }
    Ok(())
}

fn pin_lead(
    ctx: &BackendContext<'_>,
    selector: &og::LeadAgentSelector,
) -> Result<og::LeadAgentSelector, RuntimeError> {
    let controller = AgentController::new(ctx.runtime);
    let scope = state_scope(ctx.caller);
    let agent_id = match selector {
        og::LeadAgentSelector::Explicit { agent_id } => agent_id.clone(),
        og::LeadAgentSelector::ComponentOwner { component } => controller
            .owner_of(&scope, component)?
            .unwrap_or_else(|| "malkovich".into()),
        og::LeadAgentSelector::Malkovich => "malkovich".into(),
    };
    if !controller.load_agent(&scope, &agent_id)?.is_some_and(|agent| agent.accepts_new_messages()) {
        return Err(RuntimeError::denied("pinned workflow lead is unavailable"));
    }
    Ok(og::LeadAgentSelector::Explicit { agent_id })
}

fn require_lead_call(
    ctx: &BackendContext<'_>,
    id: &str,
    root_id: &str,
    agent_id: Option<&str>,
) -> Result<(), RuntimeError> {
    let checkpoint = ctx.checkpoint.ok_or_else(|| RuntimeError::denied("workflow lead checkpoint required"))?;
    let attribution = &checkpoint.attribution;
    if agent_id.is_none() || attribution.agent_id.as_deref() != agent_id
        || attribution.run_id != id || attribution.root_id != root_id
        || attribution.requestor_principal_id != ctx.caller.principal_id
        || attribution.requestor_session_id != ctx.caller.session_id
        || attribution.requestor_session_genesis != ctx.caller.session_genesis
    {
        return Err(RuntimeError::denied("workflow lead or root attribution mismatch"));
    }
    Ok(())
}

fn linked_workstack(
    runtime: &Runtime,
    caller: &VerifiedCaller,
    id: &str,
    root_id: &str,
) -> Result<WorkstackRecord, RuntimeError> {
    let (parent, _) = AgentController::new(runtime)
        .load_workstack(&state_scope(caller), id)?
        .ok_or_else(|| RuntimeError::denied("workflow parent not found"))?;
    if parent.workstack_id != id || parent.root_id != root_id
        || parent.requestor_principal_id != caller.principal_id
        || parent.requestor_session_id != caller.session_id
        || !matches!(parent.lifecycle,
            WorkstackLifecycle::Accepted | WorkstackLifecycle::Led |
            WorkstackLifecycle::Working | WorkstackLifecycle::Blocked)
        || parent.budget.deadline_unix_ms <= chrono::Utc::now().timestamp_millis()
    {
        return Err(RuntimeError::denied("workflow parent scope, lifecycle or deadline mismatch"));
    }
    Ok(parent)
}

fn require_live_graph(runtime: &Runtime, caller: &VerifiedCaller, run: &og::WorkflowRun) -> Result<()> {
    ensure!(run.spec.requestor == run_scope(caller)
        && run.pins.catalog_revision == runtime.catalog().hash()
        && run.pins.policy_revision == POLICY_REVISION
        && run.pins.content_digest == run.spec.workflow.content_digest,
        "workflow scope or graph pins changed");
    let head = runtime.core().orchestration_get(
        &state_scope(caller), DOMAIN, &format!("graph:{}", run.pins.workflow_id),
    )?.context("workflow definition missing")?;
    ensure!(head.value["disabled"] == false, "workflow is disabled");
    if let Some(deadline) = &run.spec.budget_deadline {
        ensure!(chrono::DateTime::parse_from_rfc3339(deadline)? > chrono::Utc::now(), "workflow deadline expired");
    }
    Ok(())
}

fn scoped_run(runtime: &Runtime, caller: &VerifiedCaller, id: &str) -> Result<og::WorkflowRun> {
    let record = runtime.core().orchestration_get(&state_scope(caller), DOMAIN, &format!("run:{id}"))?
        .context("workflow run is unavailable")?;
    let run: og::WorkflowRun = serde_json::from_value(record.value)?;
    ensure!(run.revision == record.revision && run.run_id == id && run.spec.requestor == run_scope(caller),
        "workflow run scope or revision mismatch");
    Ok(run)
}

fn waiting_child(run: &og::WorkflowRun) -> Option<&og::WorkflowTask> {
    run.tasks.iter().find(|task| task.status == og::TaskStatus::NeedsReview && task.child_workstack.is_some())
}

fn notify_after_release(ctx: &BackendContext<'_>, id: &str) -> Result<(), RuntimeError> {
    let release = ctx.runtime.root_release(ctx.caller)?;
    let runtime = ctx.runtime.clone();
    let caller = ctx.caller.for_background();
    let id = id.to_owned();
    tokio::spawn(async move {
        release.wait().await;
        notify_workflow(&runtime, &caller, &id).await;
    });
    Ok(())
}

async fn notify_workflow(runtime: &Runtime, caller: &VerifiedCaller, id: &str) {
    // The wake is not the event. Always re-read the scoped committed run;
    // delayed or duplicate notifications must not redispatch an earlier task.
    let result = async {
        let run = scoped_run(runtime, caller, id)?;
        if let Some(child) = waiting_child(&run).and_then(|task| task.child_workstack.as_ref()) {
            return runtime.workspace()
                .workflow_child_changed(runtime, caller, id, &child.workstack_id).await;
        }
        if run.status.terminal() || run.status == og::WorkflowRunStatus::NeedsReview {
            if run.spec.workstack_id.is_some() || !run.ready_nodes.is_empty() {
                crate::runtime_agents::workflow_changed(runtime, caller, id).await?;
            }
        }
        Ok::<(), RuntimeError>(())
    }.await;
    if let Err(error) = result {
        tracing::warn!(run_id = %id, %error, "workflow wake not delivered; durable state retained");
    }
}

impl super::WorkspaceRuntime {
    pub(crate) fn agent_wake_checkpoint(
        &self,
        caller: &VerifiedCaller,
        run_id: &str,
        root_id: &str,
        operation_id: Uuid,
        args: &Value,
    ) -> Result<CallCheckpoint, RuntimeError> {
        let attribution = attribution_for(caller, "workflow-object-graph", run_id,
            "workflow_changed", &operation_id.to_string(), root_id, None);
        workflow_checkpoint(caller, AGENT_DOMAIN, "workflow_changed", args, attribution)
    }

    pub(crate) fn validate_agent_node(
        &self,
        ctx: &BackendContext<'_>,
        link: &WorkflowNodeLink,
        agent_id: &str,
        intent: &IntentSpec,
    ) -> Result<(), RuntimeError> {
        let run = scoped_run(ctx.runtime, ctx.caller, &link.run_id)?;
        require_live_graph(ctx.runtime, ctx.caller, &run)?;
        let task = run.tasks.iter().find(|task| task.task_id == link.task_id)
            .ok_or_else(|| RuntimeError::denied("agent task does not exist"))?;
        let attempt = task.attempts.last().ok_or_else(|| RuntimeError::denied("agent task not leased"))?;
        let node = run.spec.workflow.nodes.iter().find(|node| node.node_id == task.node_id)
            .ok_or_else(|| RuntimeError::denied("agent node disappeared"))?;
        if run.status != og::WorkflowRunStatus::Running || run.spec.root_id != link.root_id
            || task.status != og::TaskStatus::Running || attempt.status != og::TaskStatus::Running
            || attempt.attempt_id != link.attempt_id || attempt.lease.fence != run.revision
            || attempt.lease.owner_epoch != self.workflows.inner.epoch
            || attempt.operation_id.as_deref() != Some(ctx.operation.operation_id())
            || attempt.receipt.is_some()
            || !matches!(&node.binding,
                og::ObjectBinding::AgentRecord { agent_id: target, definition_version, method, .. }
                  if target == agent_id && *definition_version == link.definition_version && method == "submit_request")
        {
            return Err(RuntimeError::denied("agent node differs from the leased workflow operation"));
        }
        let deadline = chrono::DateTime::parse_from_rfc3339(&attempt.lease.deadline)
            .context("agent node lease deadline unavailable")?;
        if deadline <= chrono::Utc::now()
            || run.spec.budget_deadline.as_ref().is_some_and(|limit| {
                chrono::DateTime::parse_from_rfc3339(limit)
                    .is_ok_and(|date| intent.budget.deadline_unix_ms > date.timestamp_millis())
            })
        {
            return Err(RuntimeError::denied("agent node exceeds workflow deadline"));
        }
        validate_child_scope(ctx.runtime, ctx.caller, &run, intent)
    }

    /// Continuations recheck an accepted submission, not the expired lease
    /// that admitted it. This proves linkage only; current grants still apply.
    pub(crate) fn validate_waiting_child(
        &self,
        runtime: &Runtime,
        caller: &VerifiedCaller,
        run_id: &str,
        workstack: &WorkstackRecord,
    ) -> Result<(), RuntimeError> {
        let run = scoped_run(runtime, caller, run_id)?;
        require_live_graph(runtime, caller, &run)?;
        let task = waiting_child(&run)
            .ok_or_else(|| RuntimeError::denied("workflow is not waiting for a child"))?;
        let current = accepted_child(runtime, caller, &run, task)?;
        if current.workstack_id != workstack.workstack_id || current.root_id != workstack.root_id
            || current.revision != workstack.revision || current.lifecycle != workstack.lifecycle
            || current.is_terminal() || current.budget.deadline_unix_ms <= chrono::Utc::now().timestamp_millis()
        {
            return Err(RuntimeError::denied("stale or inactive workflow continuation"));
        }
        validate_child_scope(runtime, caller, &run, &current.intent)
    }

    pub(crate) async fn workflow_child_changed(
        &self,
        runtime: &Runtime,
        caller: &VerifiedCaller,
        run_id: &str,
        workstack_id: &str,
    ) -> Result<(), RuntimeError> {
        if self.workflows.run_owned(run_id) {
            // The owner re-reads the child after committing the receipt and
            // releasing its slot, including a child that completed immediately.
            return Ok(());
        }
        let run = scoped_run(runtime, caller, run_id)?;
        if run.status != og::WorkflowRunStatus::NeedsReview {
            return Ok(());
        }
        let Some(task) = waiting_child(&run) else { return Ok(()) };
        let Some(child) = &task.child_workstack else { return Ok(()) };
        if child.workstack_id != workstack_id {
            return Ok(());
        }
        runtime.authorize_nested(caller, AGENT_DOMAIN, "get_workstack").await?;
        let (record, _) = AgentController::new(runtime).load_workstack(&state_scope(caller), workstack_id)?
            .ok_or_else(|| RuntimeError::denied("agent child unavailable"))?;
        if !record.is_terminal() {
            return Ok(());
        }
        let attempt = task.attempts.last().context("missing submission attempt")?;
        let args = json!({
            "run_id": run_id, "node_id": task.node_id, "expected_revision": run.revision,
            "root_id": run.spec.root_id, "workstack_id": run.spec.workstack_id,
        });
        let attribution = attribution_for(caller, "workflow-agent-result", run_id, &task.task_id,
            &attempt.attempt_id, &run.spec.root_id, record.lead_agent_id);
        let checkpoint = workflow_checkpoint(caller, DOMAIN, "run_workflow_node", &args, attribution)?;
        runtime.invoke_fuse_with_checkpoint(caller, DOMAIN, "run_workflow_node", args, Uuid::new_v4(), checkpoint).await?;
        Ok(())
    }
}

fn validate_child_scope(
    runtime: &Runtime,
    caller: &VerifiedCaller,
    run: &og::WorkflowRun,
    intent: &IntentSpec,
) -> Result<(), RuntimeError> {
    if let Some(id) = &run.spec.workstack_id {
        let parent = linked_workstack(runtime, caller, id, &run.spec.root_id)?;
        if !parent.budget.contains(&intent.budget)
            || parent.intent.project_id != intent.project_id
            || (parent.intent.read_only && !intent.read_only)
            || !intent.resources.iter().all(|resource| parent.intent.resources.contains(resource))
            || !parent.intent.constraints.iter().all(|rule| intent.constraints.contains(rule))
        {
            return Err(RuntimeError::denied("agent node widens request scope or budget"));
        }
    }
    Ok(())
}

fn accepted_child(
    runtime: &Runtime,
    caller: &VerifiedCaller,
    run: &og::WorkflowRun,
    task: &og::WorkflowTask,
) -> Result<WorkstackRecord, RuntimeError> {
    let child = task.child_workstack.as_ref().context("missing agent child")?;
    let attempt = task.attempts.last().context("missing submission attempt")?;
    let receipt = attempt.receipt.as_ref().context("missing submission receipt")?;
    let node = run.spec.workflow.nodes.iter().find(|node| node.node_id == task.node_id)
        .context("missing agent node")?;
    let (record, envelope) = AgentController::new(runtime)
        .load_workstack(&state_scope(caller), &child.workstack_id)?
        .ok_or_else(|| RuntimeError::denied("agent child unavailable"))?;
    if run.status != og::WorkflowRunStatus::NeedsReview || task.status != og::TaskStatus::NeedsReview
        || attempt.status != og::TaskStatus::Succeeded
        || attempt.operation_id.as_deref() != Some(receipt.operation_id.as_str())
        || record.root_id != run.spec.root_id || record.workstack_id != child.workstack_id
        || record.revision != envelope.revision || record.revision < child.revision
        || record.requestor_principal_id != caller.principal_id
        || record.requestor_session_id != caller.session_id
        || !record.workflow_refs.contains(&format!("parent_run:{}", run.run_id))
        || !matches!(&node.binding, og::ObjectBinding::AgentRecord { agent_id, .. }
            if record.lead_agent_id.as_ref() == Some(agent_id))
        || receipt.operation_id != envelope.owner_operation_id
        || child.owner_operation_id != receipt.operation_id
        || receipt.plugin_id != AGENT_DOMAIN || receipt.method != "submit_request"
        || receipt.terminal_event_id.is_none() || receipt.terminal_event_hash.is_none()
    {
        return Err(RuntimeError::denied("unproven workflow child"));
    }
    Ok(record)
}

/// The executor's receipt belongs to its own role. The agent publishes a
/// scoped statement only after matching the complete typed output to that
/// receipt. An unsatisfied evidence item on its own is never a failed test.
fn proven_nonzero_exit(evidence: &[op_agents::agent::EvidenceRef]) -> bool {
    let mut exits = evidence.iter().filter(|e| e.kind == "owned_container_exit_nonzero");
    let Some(domain) = exits.next() else { return false };
    let mut commands = evidence.iter().filter(|e| e.kind == "identity_sled.execute_in_owned_container");
    let Some(method) = commands.next() else { return false };
    exits.next().is_none() && commands.next().is_none()
        && !domain.satisfied && !method.satisfied
        && !domain.reference.is_empty() && method.reference == domain.reference
        && domain.digest.as_deref().is_some_and(|digest| !digest.is_empty()) && method.digest == domain.digest
}

async fn settle_child(
    ctx: &BackendContext<'_>,
    mut run: og::WorkflowRun,
    input: &RunWorkflowNodeInput,
) -> Result<BackendOutcome, RuntimeError> {
    ctx.runtime.authorize_nested(ctx.caller, AGENT_DOMAIN, "get_workstack").await?;
    let checkpoint = ctx.checkpoint.ok_or_else(|| RuntimeError::denied("child receipt checkpoint required"))?;
    let index = run.tasks.iter().position(|task| task.node_id == input.node_id)
        .context("missing agent task")?;
    let record = accepted_child(ctx.runtime, ctx.caller, &run, &run.tasks[index])?;
    let task = &mut run.tasks[index];
    let child = task.child_workstack.as_mut().context("missing agent child")?;
    let attempt = task.attempts.last().context("missing submission attempt")?;
    let node = run.spec.workflow.nodes.iter().find(|node| node.node_id == task.node_id)
        .context("missing agent node")?;
    let origin = &checkpoint.attribution;
    if origin.policy_id != "workflow-agent-result" || origin.run_id != run.run_id
        || origin.task_id != task.task_id || origin.attempt_id != attempt.attempt_id
        || origin.root_id != run.spec.root_id || !record.is_terminal()
    {
        return Err(RuntimeError::denied("unproven or nonterminal workflow child"));
    }
    let controller = AgentController::new(ctx.runtime);
    child.revision = record.revision;
    let expect_failure = node.catalog_stage.as_ref()
        .is_some_and(|stage| stage.expected == og::ExpectedOutcome::Failure);
    task.status = match record.lifecycle {
        WorkstackLifecycle::Satisfied if expect_failure => og::TaskStatus::DomainFailed,
        WorkstackLifecycle::Satisfied => og::TaskStatus::Succeeded,
        WorkstackLifecycle::Failed if proven_nonzero_exit(&record.evidence) => {
            if expect_failure { og::TaskStatus::Succeeded } else { og::TaskStatus::DomainFailed }
        }
        WorkstackLifecycle::OutcomeUnknown => og::TaskStatus::OutcomeUnknown,
        _ => og::TaskStatus::Interrupted,
    };
    task.reason = Some(format!("child workstack {}", record.lifecycle.as_str()));
    if matches!(task.status, og::TaskStatus::Succeeded | og::TaskStatus::DomainFailed) {
        let mut output = serde_json::to_value(controller.summarize(&record))?;
        output.as_object_mut().context("invalid child summary")?
            .retain(|key, _| node.output_ports.iter().any(|port| &port.name == key));
        if let Err(error) = og::validate_node_output(node, &output) {
            task.status = og::TaskStatus::Interrupted;
            task.reason = Some(format!("child completed but output could not be released: {error}"));
        } else {
            run.results.insert(node.node_id.clone(), output.clone());
            task.result = Some(output);
        }
    }
    advance_run(&mut run);
    commit_transition(ctx.runtime, ctx.operation, &mut run, None)?;
    Ok(super::outcome(
        serde_json::to_value(run_summary(&run, 0, false))?,
        BackendStateUpdate::Unchanged,
        super::private_scope(ctx),
    ))
}

fn now_rfc3339() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Nanos, true)
}

fn enum_text<T: serde::Serialize>(value: &T) -> Result<String> {
    match serde_json::to_value(value)? {
        Value::String(text) => Ok(text),
        _ => bail!("orchestration enum did not serialize to text"),
    }
}

fn cozo(runtime: &Runtime) -> Result<Arc<CozoGraphShuttle>> {
    let store = runtime.chat().episode_store();
    store.initialize_orchestration_store()?;
    Ok(store)
}

fn stored_workflow_row(
    scope: &OrchestrationScope,
    workflow: &og::ObjectWorkflow,
    revision: u64,
    status: &str,
    updated_at: &str,
) -> Result<StoredObjectWorkflow> {
    Ok(StoredObjectWorkflow {
        scope: scope.clone(),
        workflow_id: workflow.workflow_id.clone(),
        version: workflow.version,
        name: workflow.name.clone(),
        description: workflow.description.clone(),
        status: status.to_owned(),
        content_digest: workflow.content_digest.clone(),
        lead_agent_json: serde_json::to_string(
            &workflow
                .lead_agent
                .clone()
                .unwrap_or(og::LeadAgentSelector::Malkovich),
        )?,
        component: workflow.component.clone(),
        catalog_revision: workflow.catalog_revision.clone(),
        policy_revision: workflow.policy_revision,
        body_json: serde_json::to_string(workflow)?,
        revision,
        updated_at: updated_at.to_owned(),
    })
}

fn workflow_node_rows(
    scope: &OrchestrationScope,
    workflow: &og::ObjectWorkflow,
) -> Result<Vec<ObjectGraphNodeRow>> {
    workflow
        .nodes
        .iter()
        .map(|node| {
            let binding_value = serde_json::to_value(&node.binding)?;
            let binding_kind = binding_value
                .get("kind")
                .and_then(Value::as_str)
                .context("node binding has no kind")?
                .to_owned();
            Ok(ObjectGraphNodeRow {
                scope: scope.clone(),
                workflow_id: workflow.workflow_id.clone(),
                version: workflow.version,
                node_id: node.node_id.clone(),
                plugin_id: node.plugin_id.clone(),
                object_path: node.object_path.clone(),
                schema_hash: node.schema_hash.clone(),
                schema_version: node.schema_version.clone(),
                policy_revision: node.policy_revision,
                binding_kind,
                binding_json: serde_json::to_string(&node.binding)?,
                input_ports_json: serde_json::to_string(&node.input_ports)?,
                output_ports_json: serde_json::to_string(&node.output_ports)?,
                arguments_json: serde_json::to_string(&node.arguments)?,
                condition_json: node
                    .condition
                    .as_ref()
                    .map(serde_json::to_string)
                    .transpose()?,
                checkpoint_json: node
                    .checkpoint
                    .as_ref()
                    .map(serde_json::to_string)
                    .transpose()?,
            })
        })
        .collect()
}

fn workflow_edge_rows(
    scope: &OrchestrationScope,
    workflow: &og::ObjectWorkflow,
) -> Result<Vec<ObjectGraphEdgeRow>> {
    Ok(workflow
        .connections
        .iter()
        .map(|edge| ObjectGraphEdgeRow {
            scope: scope.clone(),
            workflow_id: workflow.workflow_id.clone(),
            version: workflow.version,
            from_node: edge.from_node.clone(),
            from_port: edge.from_port.clone(),
            to_node: edge.to_node.clone(),
            to_port: edge.to_port.clone(),
            expected_contract_digest: edge.expected_contract_digest.clone(),
        })
        .collect())
}

fn mirror_workflow_definition(
    store: &CozoGraphShuttle,
    scope: &OrchestrationScope,
    workflow: &og::ObjectWorkflow,
    revision: u64,
    expected_revision: Option<u64>,
    status: &str,
    updated_at: &str,
) -> Result<()> {
    let row = stored_workflow_row(scope, workflow, revision, status, updated_at)?;
    let nodes = workflow_node_rows(scope, workflow)?;
    let edges = workflow_edge_rows(scope, workflow)?;
    store.put_object_workflow(&row, &nodes, &edges, expected_revision)?;
    Ok(())
}

fn mirror_disable_workflow(
    store: &CozoGraphShuttle,
    scope: &OrchestrationScope,
    workflow_id: &str,
    expected_revision: u64,
    updated_at: &str,
) -> Result<()> {
    store.disable_object_workflow(scope, workflow_id, expected_revision, updated_at)?;
    Ok(())
}

fn stored_run_row(scope: &OrchestrationScope, run: &og::WorkflowRun) -> Result<StoredWorkflowRun> {
    Ok(StoredWorkflowRun {
        scope: scope.clone(),
        run_id: run.run_id.clone(),
        workflow_id: run.pins.workflow_id.clone(),
        workflow_version: run.pins.workflow_version,
        content_digest: run.pins.content_digest.clone(),
        status: enum_text(&run.status)?,
        revision: run.revision,
        lead_agent_json: serde_json::to_string(&run.spec.lead_agent)?,
        body_json: serde_json::to_string(run)?,
        owner_epoch: run.owner_epoch.clone(),
        accepted_at: run.spec.accepted_at.clone(),
        updated_at: run.updated_at.clone(),
    })
}

fn mirror_run(
    store: &CozoGraphShuttle,
    scope: &OrchestrationScope,
    run: &og::WorkflowRun,
) -> Result<()> {
    let row = stored_run_row(scope, run)?;
    match store.get_workflow_run(scope, &run.run_id)? {
        Some(existing) if existing.revision == run.revision && existing.body_json == row.body_json => {
            Ok(())
        }
        Some(existing) if existing.revision < run.revision => {
            match store.put_workflow_run(&row, Some(existing.revision)) {
                Ok(()) => Ok(()),
                Err(_) => {
                    store.replace_workflow_run(&row)?;
                    Ok(())
                }
            }
        }
        Some(_) => {
            // Cozo is a rebuildable projection; authoritative core always wins.
            store.replace_workflow_run(&row)?;
            Ok(())
        }
        None => {
            store.put_workflow_run(&row, None)?;
            Ok(())
        }
    }
}

fn stored_checkpoint_row(
    scope: &OrchestrationScope,
    workflow_id: &str,
    checkpoint: &og::PendingCheckpoint,
    updated_at: &str,
) -> Result<StoredPendingCheckpoint> {
    Ok(StoredPendingCheckpoint {
        scope: scope.clone(),
        checkpoint_id: checkpoint.checkpoint_id.clone(),
        run_id: checkpoint.run_id.clone(),
        workflow_id: workflow_id.to_owned(),
        node_id: checkpoint.node_id.clone(),
        status: enum_text(&checkpoint.status)?,
        revision: checkpoint.revision,
        body_json: serde_json::to_string(checkpoint)?,
        created_at: checkpoint.created_at.clone(),
        updated_at: updated_at.to_owned(),
    })
}

fn mirror_checkpoint(
    store: &CozoGraphShuttle,
    scope: &OrchestrationScope,
    workflow_id: &str,
    checkpoint: &og::PendingCheckpoint,
    updated_at: &str,
) -> Result<()> {
    let row = stored_checkpoint_row(scope, workflow_id, checkpoint, updated_at)?;
    match store.get_pending_checkpoint(scope, &checkpoint.checkpoint_id)? {
        None => {
            store.put_pending_checkpoint(&row)?;
            Ok(())
        }
        Some(existing)
            if existing.revision == row.revision
                && existing.status == row.status
                && existing.body_json == row.body_json =>
        {
            Ok(())
        }
        Some(existing)
            if existing.revision < row.revision && row.revision == existing.revision + 1 =>
        {
            match store.consume_pending_checkpoint(&row, existing.revision) {
                Ok(_) => Ok(()),
                Err(_) => {
                    store.replace_pending_checkpoint(&row)?;
                    Ok(())
                }
            }
        }
        Some(_) => {
            // Cozo is a rebuildable projection; core checkpoint always wins.
            store.replace_pending_checkpoint(&row)?;
            Ok(())
        }
    }
}

fn append_activity(
    store: &CozoGraphShuttle,
    scope: &OrchestrationScope,
    workflow_id: &str,
    run_id: &str,
    task_id: Option<&str>,
    node_id: Option<&str>,
    kind: &str,
    status: &str,
    operation_id: Option<&str>,
    receipt_ref: Option<&og::ReceiptRef>,
    detail: &WorkflowActivityDetail,
    created_at: &str,
) -> Result<()> {
    let sequence = store.next_workflow_activity_sequence(scope, run_id)?;
    let row = WorkflowActivityRow {
        scope: scope.clone(),
        workflow_id: workflow_id.to_owned(),
        run_id: run_id.to_owned(),
        task_id: task_id.map(str::to_owned),
        node_id: node_id.map(str::to_owned),
        sequence,
        kind: kind.to_owned(),
        status: status.to_owned(),
        operation_id: operation_id.map(str::to_owned),
        receipt_ref_json: receipt_ref.map(serde_json::to_string).transpose()?,
        detail_json: serde_json::to_string(detail)?,
        created_at: created_at.to_owned(),
    };
    store.append_workflow_activity(&row)?;
    Ok(())
}

fn append_activity_logged(
    runtime: &Runtime,
    scope: &OrchestrationScope,
    workflow_id: &str,
    run_id: &str,
    task_id: Option<&str>,
    node_id: Option<&str>,
    kind: &str,
    status: &str,
    operation_id: Option<&str>,
    receipt_ref: Option<&og::ReceiptRef>,
    detail: &WorkflowActivityDetail,
) {
    let created_at = now_rfc3339();
    match cozo(runtime).and_then(|store| {
        append_activity(
            &store,
            scope,
            workflow_id,
            run_id,
            task_id,
            node_id,
            kind,
            status,
            operation_id,
            receipt_ref,
            detail,
            &created_at,
        )
    }) {
        Ok(()) => {}
        Err(error) => {
            tracing::warn!(%run_id, %kind, %error, "workflow activity Cozo append failed; core run body remains authoritative");
        }
    }
}

fn mirror_run_logged(runtime: &Runtime, scope: &OrchestrationScope, run: &og::WorkflowRun) {
    if let Err(error) = cozo(runtime).and_then(|store| mirror_run(&store, scope, run)) {
        tracing::warn!(run_id = %run.run_id, %error, "workflow run Cozo mirror failed; authoritative core record retained");
    }
}

fn activity_entry(row: &WorkflowActivityRow) -> Result<WorkflowActivityEntry> {
    Ok(WorkflowActivityEntry {
        workflow_id: row.workflow_id.clone(),
        run_id: row.run_id.clone(),
        task_id: row.task_id.clone(),
        node_id: row.node_id.clone(),
        sequence: row.sequence,
        kind: row.kind.clone(),
        status: row.status.clone(),
        operation_id: row.operation_id.clone(),
        receipt_ref: row
            .receipt_ref_json
            .as_ref()
            .map(|json| serde_json::from_str(json))
            .transpose()?,
        detail: serde_json::from_str(&row.detail_json)?,
        created_at: row.created_at.clone(),
    })
}

fn graph_head_from_cozo(row: &StoredObjectWorkflow) -> Result<WorkflowGraphHead> {
    let status = if row.status == "disabled" {
        og::DefinitionStatus::Disabled
    } else if row.status == "retired" {
        og::DefinitionStatus::Retired
    } else {
        og::DefinitionStatus::Enabled
    };
    Ok(WorkflowGraphHead {
        workflow_id: row.workflow_id.clone(),
        version: row.version,
        status,
        content_digest: row.content_digest.clone(),
        lead_agent: serde_json::from_str(&row.lead_agent_json)?,
        component: row.component.clone(),
        catalog_revision: row.catalog_revision.clone(),
        policy_revision: row.policy_revision,
        revision: row.revision,
        updated_at: row.updated_at.clone(),
    })
}

/// Ensure the Cozo materialization matches authoritative core graph records.
/// Returns the authoritative latest graph and head metadata after repair.
fn sync_graph_from_core(
    store: &CozoGraphShuttle,
    core: &BridgeCore,
    scope: &OrchestrationScope,
    workflow_id: &str,
) -> Result<Option<(og::ObjectWorkflow, WorkflowGraphHead)>> {
    let state = StateScope::Private {
        principal_id: scope.principal_id.clone(),
        session_id: scope.session_id.clone(),
    };
    let head_key = format!("graph:{workflow_id}");
    let Some(head_record) = core.orchestration_get(&state, DOMAIN, &head_key)? else {
        return Ok(None);
    };
    let version = head_record
        .value
        .get("version")
        .and_then(Value::as_u64)
        .context("core workflow head has no version")?;
    let disabled = head_record
        .value
        .get("disabled")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let updated_at = head_record
        .value
        .get("updated_at")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .unwrap_or_else(now_rfc3339);
    let version_key = format!("graph_version:{workflow_id}:{version:020}");
    let version_record = core
        .orchestration_get(&state, DOMAIN, &version_key)?
        .context("core workflow version body is absent")?;
    let workflow: og::ObjectWorkflow = serde_json::from_value(version_record.value)?;
    let mirror = store.get_object_workflow(scope, workflow_id, None)?;
    let expected_status = if disabled { "disabled" } else { "enabled" };
    let expected_nodes = workflow_node_rows(scope, &workflow)?;
    let expected_edges = workflow_edge_rows(scope, &workflow)?;
    let current_nodes = store
        .query_object_nodes(scope, workflow_id, version)
        .unwrap_or_default();
    let current_edges = store
        .query_object_edges(scope, workflow_id, version)
        .unwrap_or_default();
    let graph_rows_complete = current_nodes == expected_nodes && current_edges == expected_edges;
    let needs_rebuild = mirror
        .as_ref()
        .is_none_or(|row| row.version != version || row.status != expected_status)
        || !graph_rows_complete;
    if needs_rebuild {
        let existing_version = mirror.as_ref().map(|row| row.version).unwrap_or(0);
        let mut previous_revision = mirror.as_ref().map(|row| row.revision).unwrap_or(0);
        for number in (existing_version + 1)..=version {
            let key = format!("graph_version:{workflow_id}:{number:020}");
            let record = core
                .orchestration_get(&state, DOMAIN, &key)?
                .with_context(|| format!("core workflow version {number} is absent"))?;
            let body: og::ObjectWorkflow = serde_json::from_value(record.value)?;
            let revision = previous_revision
                .checked_add(1)
                .context("workflow mirror revision exhausted")?;
            let expected = if previous_revision == 0 {
                None
            } else {
                Some(previous_revision)
            };
            mirror_workflow_definition(
                store,
                scope,
                &body,
                revision,
                expected,
                "enabled",
                &updated_at,
            )?;
            previous_revision = revision;
        }
        if !graph_rows_complete {
            if let Some(row) = store.get_object_workflow(scope, workflow_id, None)? {
                if row.version == version {
                    mirror_workflow_definition(
                        store,
                        scope,
                        &workflow,
                        row.revision,
                        None,
                        "enabled",
                        &updated_at,
                    )?;
                }
            }
        }
        if disabled {
            if let Some(row) = store.get_object_workflow(scope, workflow_id, None)? {
                if row.status != "disabled" {
                    mirror_disable_workflow(
                        store,
                        scope,
                        workflow_id,
                        row.revision,
                        &updated_at,
                    )?;
                }
            }
        }
    }
    let row = store
        .get_object_workflow(scope, workflow_id, Some(version))?
        .context("cozo workflow version body unavailable after sync")?;
    let mut stored: og::ObjectWorkflow = serde_json::from_str(&row.body_json)?;
    let head = graph_head_from_cozo(
        &store
            .get_object_workflow(scope, workflow_id, None)?
            .context("cozo workflow head unavailable after sync")?,
    )?;
    // The version body is immutable authored content; lifecycle status is
    // authoritative on the mutable head and must be presented consistently.
    stored.status = head.status.clone();
    Ok(Some((stored, head)))
}

fn sync_run_from_core(
    store: &CozoGraphShuttle,
    core: &BridgeCore,
    scope: &OrchestrationScope,
    run_id: &str,
) -> Result<Option<og::WorkflowRun>> {
    let state = StateScope::Private {
        principal_id: scope.principal_id.clone(),
        session_id: scope.session_id.clone(),
    };
    let Some(record) = core.orchestration_get(&state, DOMAIN, &format!("run:{run_id}"))? else {
        return Ok(None);
    };
    let run: og::WorkflowRun = serde_json::from_value(record.value)?;
    ensure!(run.run_id == run_id && run.revision == record.revision, "workflow run pin mismatch");
    if let Err(error) = mirror_run(store, scope, &run) {
        tracing::warn!(%run_id, %error, "workflow mirror unavailable; using committed run");
    }
    Ok(Some(run))
}

fn ensure_activity_rebuilt(
    store: &CozoGraphShuttle,
    scope: &OrchestrationScope,
    run: &og::WorkflowRun,
) -> Result<()> {
    let existing =
        store.list_workflow_activity(scope, Some(&run.run_id), None, None, None, 1)?;
    if !existing.is_empty() {
        return Ok(());
    }
    let detail = WorkflowActivityDetail {
        outcome: Some("queued".into()),
        ..WorkflowActivityDetail::default()
    };
    append_activity(
        store,
        scope,
        &run.pins.workflow_id,
        &run.run_id,
        None,
        None,
        "run.accepted",
        "queued",
        None,
        None,
        &detail,
        &run.spec.accepted_at,
    )?;
    for task in &run.tasks {
        let status_text = enum_text(&task.status)?;
        let detail = WorkflowActivityDetail {
            task_status: Some(status_text.clone()),
            outcome: Some(status_text.clone()),
            reason: task.reason.clone(),
            checkpoint_id: task.checkpoint_id.clone(),
            ..WorkflowActivityDetail::default()
        };
        append_activity(
            store,
            scope,
            &run.pins.workflow_id,
            &run.run_id,
            Some(&task.task_id),
            Some(&task.node_id),
            "task.reconstructed",
            &status_text,
            None,
            None,
            &detail,
            &run.updated_at,
        )?;
        for attempt in &task.attempts {
            let attempt_status = enum_text(&attempt.status)?;
            let detail = WorkflowActivityDetail {
                attempt_id: Some(attempt.attempt_id.clone()),
                lease_fence: Some(attempt.lease.fence),
                lease_deadline: Some(attempt.lease.deadline.clone()),
                task_status: Some(attempt_status.clone()),
                outcome: Some(attempt_status.clone()),
                reason: attempt.reason.clone(),
                ..WorkflowActivityDetail::default()
            };
            append_activity(
                store,
                scope,
                &run.pins.workflow_id,
                &run.run_id,
                Some(&task.task_id),
                Some(&task.node_id),
                "node.reconstructed",
                &attempt_status,
                attempt.operation_id.as_deref(),
                attempt.receipt.as_ref(),
                &detail,
                attempt
                    .finished_at
                    .as_deref()
                    .unwrap_or(attempt.started_at.as_str()),
            )?;
        }
    }
    Ok(())
}

impl Workflows {
    pub(super) fn new() -> Self {
        Self {
            inner: Arc::new(Inner {
                epoch: Uuid::new_v4().to_string(),
                slots: Arc::new(Semaphore::new(64)),
                workers: Semaphore::new(2),
                active: StdMutex::new(HashMap::new()),
                runs: StdMutex::new(HashMap::new()),
                reconciled_scopes: StdMutex::new(HashSet::new()),
                shutting_down: AtomicBool::new(false),
                store: OnceCell::new(),
            }),
        }
    }

    async fn store(&self, runtime: &Runtime) -> Result<Arc<CozoGraphShuttle>> {
        self.inner
            .store
            .get_or_try_init(|| async {
                let store = runtime.chat().episode_store();
                let initialize = store.clone();
                tokio::task::spawn_blocking(move || {
                    initialize.initialize_workflow_execution_store()?;
                    initialize.initialize_orchestration_store()
                })
                .await??;
                Ok::<_, anyhow::Error>(store)
            })
            .await
            .cloned()
    }

    pub(super) fn close_and_drain(&self) {
        self.inner.shutting_down.store(true, Ordering::Release);
        self.inner.slots.close();
        // Wake paused workers so their owners observe shutdown and settle.
        if let Ok(active) = self.inner.active.lock() {
            for execution in active.values() {
                execution.changed.notify_one();
            }
        }
        if let Ok(runs) = self.inner.runs.lock() {
            for execution in runs.values() {
                execution.changed.notify_one();
            }
        }
    }

    /// Wait for tracked workflow owners to settle or retain their durable
    /// nonterminal phase. The outer shutdown deadline bounds this wait; no
    /// owner is aborted or silently dropped.
    pub(super) async fn drain(&self) {
        loop {
            let has_legacy = self
                .inner
                .active
                .lock()
                .map(|active| !active.is_empty())
                .unwrap_or(false);
            let has_runs = self
                .inner
                .runs
                .lock()
                .map(|runs| !runs.is_empty())
                .unwrap_or(false);
            if !has_legacy && !has_runs {
                return;
            }
            if let Ok(active) = self.inner.active.lock() {
                for execution in active.values() {
                    execution.changed.notify_one();
                }
            }
            if let Ok(runs) = self.inner.runs.lock() {
                for execution in runs.values() {
                    execution.changed.notify_one();
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    async fn reconcile_scope(&self, ctx: &BackendContext<'_>) -> Result<(), RuntimeError> {
        let key = format!(
            "{}:{}:{}",
            ctx.caller.principal_id, ctx.caller.session_id, ctx.caller.session_genesis
        );
        if self
            .inner
            .reconciled_scopes
            .lock()
            .map_err(|_| RuntimeError::before_effect(anyhow::anyhow!("workflow owner poisoned")))?
            .contains(&key)
        {
            return Ok(());
        }
        let core = ctx.runtime.core();
        let state = state_scope(ctx.caller);
        let cozo_scope = orchestration_scope(ctx.caller);
        let mut after: Option<String> = None;
        let mut keys = Vec::new();
        for _ in 0..4 {
            let page = core
                .orchestration_list(&state, DOMAIN, "run:", after.as_deref(), 256)
                .map_err(RuntimeError::before_effect)?;
            if page.is_empty() {
                break;
            }
            let last = page.last().map(|(key, _)| key.clone());
            let complete = page.len() < 256;
            keys.extend(page.into_iter().map(|(key, record)| (key, record)));
            if complete {
                break;
            }
            after = last;
        }
        for (key, record) in keys {
            let run: og::WorkflowRun = match serde_json::from_value(record.value) {
                Ok(run) => run,
                Err(_) => continue,
            };
            if run.spec.requestor != run_scope(ctx.caller)
                || run.status.terminal()
                || run.status == og::WorkflowRunStatus::Paused
                || self.run_owned(&run.run_id)
            {
                continue;
            }
            if run.status == og::WorkflowRunStatus::NeedsReview {
                // Restoring an owner can deliver a lost wake, never an attempt.
                if !run.ready_nodes.is_empty() || waiting_child(&run).is_some() {
                    notify_after_release(ctx, &run.run_id)?;
                }
                continue;
            }
            let mut candidate = run.clone();
            let mut unresolved = false;
            for task in &mut candidate.tasks {
                if task.status.terminal() {
                    continue;
                }
                let has_unresolved_operation = task.attempts.iter().any(|attempt| {
                    attempt.operation_id.is_some() && !attempt.status.terminal()
                });
                let terminal_control = task.attempts.iter().any(|attempt| {
                    attempt
                        .operation_id
                        .as_deref()
                        .and_then(|operation_id| {
                            core.execution_control_latest(&state, operation_id)
                                .ok()
                                .flatten()
                        })
                        .is_some_and(|control| control.proof.is_some())
                });
                if has_unresolved_operation {
                    unresolved = true;
                    task.status = og::TaskStatus::OutcomeUnknown;
                    task.reason = Some(
                        "owner epoch fenced; original operation ID retained for reconciliation; no replay"
                            .into(),
                    );
                    for attempt in &mut task.attempts {
                        if !attempt.status.terminal() {
                            attempt.status = og::TaskStatus::OutcomeUnknown;
                            attempt.reason = Some("owner epoch fenced".into());
                        }
                    }
                } else if terminal_control {
                    task.status = og::TaskStatus::NeedsReview;
                    task.reason =
                        Some("original core operation proof exists; explicit continuation required".into());
                } else {
                    task.status = og::TaskStatus::Interrupted;
                    task.reason =
                        Some("workflow owner epoch unavailable; no effect dispatched for this task".into());
                }
            }
            candidate.status = if unresolved {
                og::WorkflowRunStatus::OutcomeUnknown
            } else {
                og::WorkflowRunStatus::Interrupted
            };
            candidate.reason = Some(
                "startup reconciliation fenced old owner/leases; explicit continuation only, no automatic replay"
                    .into(),
            );
            candidate.owner_epoch = format!("fenced:{}", self.inner.epoch);
            candidate.revision = candidate
                .revision
                .checked_add(1)
                .ok_or_else(|| RuntimeError::before_effect(anyhow::anyhow!("run revision exhausted")))?;
            candidate.updated_at = now_rfc3339();
            let ready_nodes = compute_ready_nodes(&candidate);
            candidate.ready_nodes = ready_nodes;
            let writer = core
                .orchestration_writer(ctx.operation, DOMAIN, &key)
                .map_err(RuntimeError::before_effect)?;
            core.orchestration_cas(
                &writer,
                Some(run.revision),
                serde_json::to_value(&candidate)?,
            )
            .map_err(RuntimeError::before_effect)?;
            notify_after_release(ctx, &candidate.run_id)?;
            if let Ok(store) = cozo(ctx.runtime) {
                if let Err(error) = mirror_run(&store, &cozo_scope, &candidate) {
                    tracing::warn!(run_id = %candidate.run_id, %error, "reconciled run Cozo mirror failed");
                }
                let status_text = enum_text(&candidate.status)
                    .unwrap_or_else(|_| "interrupted".into());
                let detail = WorkflowActivityDetail {
                    outcome: Some(status_text.clone()),
                    reason: candidate.reason.clone(),
                    ..WorkflowActivityDetail::default()
                };
                if let Err(error) = append_activity(
                    &store,
                    &cozo_scope,
                    &candidate.pins.workflow_id,
                    &candidate.run_id,
                    None,
                    None,
                    "run.reconciled",
                    &status_text,
                    None,
                    None,
                    &detail,
                    &candidate.updated_at,
                ) {
                    tracing::warn!(run_id = %candidate.run_id, %error, "reconciliation activity append failed");
                }
            }
        }
        self.inner
            .reconciled_scopes
            .lock()
            .map_err(|_| RuntimeError::before_effect(anyhow::anyhow!("workflow owner poisoned")))?
            .insert(key);
        Ok(())
    }

    pub(super) async fn dispatch(
        &self,
        ctx: &BackendContext<'_>,
        method: &str,
        args: &Value,
    ) -> Result<BackendOutcome, RuntimeError> {
        if self.inner.shutting_down.load(Ordering::Acquire)
            && matches!(
                method,
                "run_workflow"
                    | "run_workflow_node"
                    | "resume_checkpoint"
                    | "resume_workflow_run"
                    | "resume_workflow"
                    | "start_workflow"
            )
        {
            return Err(RuntimeError::before_effect(anyhow::anyhow!(
                "workflow controller is shutting down; new work is refused before any durable mutation"
            )));
        }
        if matches!(
            method,
            "run_workflow"
                | "run_workflow_node"
                | "resume_checkpoint"
                | "pause_workflow_run"
                | "resume_workflow_run"
                | "cancel_workflow_run"
                | "start_workflow"
                | "pause_workflow"
                | "resume_workflow"
                | "cancel_workflow"
        ) {
            self.reconcile_scope(ctx).await?;
        }
        match method {
            "query_workflows" | "start_workflow" | "pause_workflow" | "resume_workflow"
            | "cancel_workflow" => self.dispatch_legacy(ctx, method, args).await,
            "discover_nodes" => {
                let input: DiscoveryInput = serde_json::from_value(args.clone())?;
                self.discover(ctx, input).await
            }
            "preview_workflow" | "validate_workflow" => {
                let workflow: og::ObjectWorkflow = serde_json::from_value(args.clone())?;
                self.validate_report(ctx, workflow).await
            }
            "create_workflow" => {
                let input: PutWorkflowInput = serde_json::from_value(args.clone())?;
                self.author(ctx, input, true).await
            }
            "update_workflow" => {
                let input: PutWorkflowInput = serde_json::from_value(args.clone())?;
                self.author(ctx, input, false).await
            }
            "get_workflow" => {
                let input: IdInput = serde_json::from_value(args.clone())?;
                self.get_graph_record(ctx, &input.id).await
            }
            "list_workflows" => {
                let input: PageInput = serde_json::from_value(args.clone())?;
                self.list_graph_records(ctx, input).await
            }
            "disable_workflow" => {
                let input: DisableWorkflowInput = serde_json::from_value(args.clone())?;
                self.disable(ctx, input).await
            }
            "run_workflow" => {
                let input: RunWorkflowInput = serde_json::from_value(args.clone())?;
                self.run_workflow(ctx, input).await
            }
            "run_workflow_node" => {
                let input: RunWorkflowNodeInput = serde_json::from_value(args.clone())?;
                self.run_workflow_node(ctx, input).await
            }
            "get_workflow_run" => {
                let input: IdInput = serde_json::from_value(args.clone())?;
                self.get_run(ctx, &input.id).await
            }
            "list_workflow_runs" => {
                let input: PageInput = serde_json::from_value(args.clone())?;
                self.list_runs(ctx, input).await
            }
            "pause_workflow_run" | "resume_workflow_run" | "cancel_workflow_run" => {
                let input: RunControlInput = serde_json::from_value(args.clone())?;
                self.control_run(ctx, method, input).await
            }
            "list_pending_checkpoints" => {
                let input: PageInput = serde_json::from_value(args.clone())?;
                self.list_pending_checkpoints(ctx, input).await
            }
            "resume_checkpoint" => {
                let input: ResumeCheckpointInput = serde_json::from_value(args.clone())?;
                self.resume_checkpoint(ctx, input).await
            }
            "list_workflow_activity" => {
                let input: WorkflowActivityInput = serde_json::from_value(args.clone())?;
                self.list_activity(ctx, input).await
            }
            "get_workflow_activity" => {
                let input: WorkflowActivityPointInput = serde_json::from_value(args.clone())?;
                self.get_activity(ctx, input).await
            }
            _ => Err(RuntimeError::unsupported(format!(
                "unknown workflow method {method}"
            ))),
        }
    }

    async fn dispatch_legacy(
        &self,
        ctx: &BackendContext<'_>,
        method: &str,
        args: &Value,
    ) -> Result<BackendOutcome, RuntimeError> {
        let store = self.store(ctx.runtime).await?;
        match method {
            "query_workflows" => {
                let input: QueryWorkflowsInput = serde_json::from_value(args.clone())?;
                let exact = input.execution_id.clone();
                let workflow = input.workflow_id.clone();
                let caller_scope = scope(ctx.caller);
                let rows = tokio::task::spawn_blocking(move || {
                    if let Some(id) = exact {
                        Ok::<_, op_cozo_store::CozoError>(
                            store
                                .get_workflow_execution(&caller_scope, &id)?
                                .into_iter()
                                .filter(|row| {
                                    workflow.as_ref().is_none_or(|id| id == &row.workflow_id)
                                })
                                .collect(),
                        )
                    } else {
                        store.list_workflow_executions(&caller_scope, workflow.as_deref(), 200)
                    }
                })
                .await??;
                let executions_truncated = input.execution_id.is_none() && rows.len() == 200;
                let mut executions = Vec::with_capacity(rows.len());
                for mut row in rows {
                    let owned = self
                        .inner
                        .active
                        .lock()
                        .map_err(|_| anyhow::anyhow!("workflow owner poisoned"))?
                        .get(&row.execution_id)
                        .is_some_and(|execution| {
                            execution.started.load(Ordering::Acquire)
                                && execution.available.load(Ordering::Acquire)
                        });
                    if !owned && !terminal(&row.status) {
                        let store = self.store(ctx.runtime).await?;
                        let exact_scope = row.scope.clone();
                        let id = row.execution_id.clone();
                        row = tokio::task::spawn_blocking(move || {
                            store.get_workflow_execution(&exact_scope, &id)
                        })
                        .await??
                        .context("workflow receipt disappeared")?;
                    }
                    executions.push(summary(&row, owned && row.owner_epoch == self.inner.epoch)?);
                }
                let mut workflows = declared_workflows(ctx.runtime)?;
                if let Some(id) = input.workflow_id {
                    workflows.retain(|workflow| workflow.id == id);
                }
                let result = serde_json::to_value(QueryWorkflowsOutput {
                    count: workflows.len(),
                    workflows,
                    executions,
                    executions_truncated,
                })?;
                Ok(super::outcome(
                    result,
                    BackendStateUpdate::Unchanged,
                    super::private_scope(ctx),
                ))
            }
            "start_workflow" => {
                self.start(ctx, store, serde_json::from_value(args.clone())?)
                    .await
            }
            "pause_workflow" => {
                let input: PauseWorkflowInput = serde_json::from_value(args.clone())?;
                self.transition(
                    ctx,
                    store,
                    method,
                    input.workflow_id,
                    input.execution_id,
                    false,
                )
                .await
            }
            "resume_workflow" => {
                let input: ResumeWorkflowInput = serde_json::from_value(args.clone())?;
                self.transition(
                    ctx,
                    store,
                    method,
                    input.workflow_id,
                    input.execution_id,
                    false,
                )
                .await
            }
            "cancel_workflow" => {
                let input: CancelWorkflowInput = serde_json::from_value(args.clone())?;
                self.transition(
                    ctx,
                    store,
                    method,
                    input.workflow_id,
                    input.execution_id,
                    input.force,
                )
                .await
            }
            _ => Err(RuntimeError::unsupported(format!(
                "unknown workflow method {method}"
            ))),
        }
    }

    // ── Object-graph discovery and validation ──────────────────────────────

    async fn discover_scope(
        &self,
        ctx: &BackendContext<'_>,
        plugin_filter: Option<&str>,
    ) -> Result<(String, Vec<og::ObjectNode>, Vec<UnresolvedObject>, BTreeSet<String>, bool), RuntimeError>
    {
        let catalog = ctx.runtime.catalog();
        let catalog_revision = catalog.hash().to_owned();
        let mut entries: Vec<_> = catalog.plugins().iter().collect();
        entries.sort_by_key(|entry| entry.id.clone());
        let mut nodes = Vec::new();
        let mut unresolved = Vec::new();
        let authorized: BTreeSet<_> = ctx.runtime.current_grants(ctx.caller).await?.into_iter().collect();
        let truncated = false;
        for entry in entries {
            if let Some(filter) = plugin_filter {
                if entry.id.as_str() != filter {
                    continue;
                }
            }
            let Some(sealed) = entry.sealed_schema_json.as_deref() else {
                unresolved.push(UnresolvedObject {
                    plugin_id: entry.id.clone(),
                    reason: "plugin has no manifest-pinned schema bytes".into(),
                });
                continue;
            };
            let schema: PluginSchema = match serde_json::from_str(sealed) {
                Ok(schema) => schema,
                Err(error) => {
                    unresolved.push(UnresolvedObject {
                        plugin_id: entry.id.clone(),
                        reason: format!("sealed schema unreadable: {error}"),
                    });
                    continue;
                }
            };
            let object_path = op_plugins::canonical::plugin_path(&entry.id);
            let mut methods: Vec<_> = schema.methods.iter().collect();
            methods.sort_by_key(|(name, _)| *name);
            let mut visible = BTreeSet::new();
            let mut read_capability = None;
            for (name, declaration) in methods {
                // A node must not schedule an unlinked graph or re-enter this
                // controller as an ordinary tool. Agent submissions below are
                // specialized to the exact visible agent and inherited root.
                if (entry.id == DOMAIN && declaration.side_effect != SideEffect::Read)
                    || (entry.id == AGENT_DOMAIN && name == "workflow_changed")
                {
                    continue;
                }
                let Some(capability) = declaration.required_capability.as_ref()
                    .filter(|capability| authorized.contains(*capability)) else { continue };
                visible.insert(name.clone());
                if declaration.side_effect == SideEffect::Read
                    && !matches!(entry.id.as_str(), DOMAIN | AGENT_DOMAIN | "identity_sled" | "browser_desktop")
                {
                    read_capability.get_or_insert_with(|| capability.clone());
                }
            }
            match og::discover_plugin_nodes(
                &entry.id,
                &object_path,
                &entry.schema_hash,
                &schema,
                POLICY_REVISION,
                &visible,
                read_capability.as_deref(),
            ) {
                Ok(mut discovered) => {
                    if entry.id == AGENT_DOMAIN {
                        if let Some(index) = discovered.iter().position(|node| {
                            matches!(&node.binding, og::ObjectBinding::Operation { method, .. }
                                if method == "submit_request")
                        }) {
                            let template = discovered.remove(index);
                            if ctx.runtime.authorize_nested(ctx.caller, AGENT_DOMAIN, "list_agents").await.is_ok()
                                && ctx.runtime.authorize_nested(ctx.caller, AGENT_DOMAIN, "get_workstack").await.is_ok()
                                && ctx.runtime.authorize_nested(ctx.caller, AGENT_DOMAIN, "submit_request").await.is_ok()
                            {
                                discover_agent_nodes(ctx, template, &mut discovered)?;
                            }
                        }
                    }
                    if discovered.is_empty() {
                        unresolved.push(UnresolvedObject {
                            plugin_id: entry.id.clone(),
                            reason: "plugin schema declares no composable operation or readable property".into(),
                        });
                        continue;
                    }
                    for node in discovered {
                        if nodes.len() >= MAX_DISCOVERED_NODES {
                            return Err(RuntimeError::before_effect(anyhow::anyhow!(
                                "node discovery exceeds capacity; catalog is too large"
                            )));
                        }
                        nodes.push(node);
                    }
                }
                Err(error) => unresolved.push(UnresolvedObject {
                    plugin_id: entry.id.clone(),
                    reason: error.to_string(),
                }),
            }
        }
        Ok((catalog_revision, nodes, unresolved, authorized, truncated))
    }

    async fn discover(
        &self,
        ctx: &BackendContext<'_>,
        input: DiscoveryInput,
    ) -> Result<BackendOutcome, RuntimeError> {
        let (catalog_revision, nodes, unresolved, _, truncated) = self
            .discover_scope(ctx, input.plugin_id.as_deref())
            .await?;
        let output = NodeDiscoveryOutput {
            catalog_revision,
            policy_revision: POLICY_REVISION,
            nodes,
            unresolved,
            truncated,
        };
        Ok(super::outcome(
            serde_json::to_value(output)?,
            BackendStateUpdate::Unchanged,
            super::private_scope(ctx),
        ))
    }

    async fn validate_report(
        &self,
        ctx: &BackendContext<'_>,
        workflow: og::ObjectWorkflow,
    ) -> Result<BackendOutcome, RuntimeError> {
        let (catalog_revision, nodes, unresolved_plugins, authorized, _) =
            self.discover_scope(ctx, None).await?;
        let mut issues = Vec::new();
        if workflow.catalog_revision != catalog_revision {
            issues.push(WorkflowValidationIssue {
                code: "stale_catalog_revision".into(),
                message: "workflow catalog revision differs from the sealed catalog".into(),
                node_id: None,
                port: None,
            });
        }
        if workflow.policy_revision != POLICY_REVISION {
            issues.push(WorkflowValidationIssue {
                code: "stale_policy_revision".into(),
                message: "workflow policy revision differs from current policy".into(),
                node_id: None,
                port: None,
            });
        }
        let (valid, order, digest) = match og::validate_workflow(&workflow, &nodes, &authorized) {
            Ok(graph) => (issues.is_empty(), graph.topological_order, Some(graph.content_digest)),
            Err(error) => {
                issues.push(WorkflowValidationIssue {
                    code: format!("{:?}", error.kind),
                    message: error.message,
                    node_id: error.node_id,
                    port: error.port,
                });
                (false, Vec::new(), None)
            }
        };
        let output = WorkflowValidationOutput {
            workflow_id: workflow.workflow_id,
            version: workflow.version,
            valid,
            content_digest: digest,
            topological_order: order,
            issues,
            unresolved_plugins,
        };
        Ok(super::outcome(
            serde_json::to_value(output)?,
            BackendStateUpdate::Unchanged,
            super::private_scope(ctx),
        ))
    }

    // ── Immutable graph records ────────────────────────────────────────────

    async fn author(
        &self,
        ctx: &BackendContext<'_>,
        input: PutWorkflowInput,
        create: bool,
    ) -> Result<BackendOutcome, RuntimeError> {
        let core = ctx.runtime.core();
        let state = state_scope(ctx.caller);
        let mut workflow = input.workflow;
        if workflow.workflow_id.is_empty()
            || workflow.workflow_id.contains(':')
            || workflow.workflow_id.len() > 256
        {
            return Err(RuntimeError::before_effect(anyhow::anyhow!(
                "invalid workflow ID"
            )));
        }
        let head_key = format!("graph:{}", workflow.workflow_id);
        let previous = core
            .orchestration_get(&state, DOMAIN, &head_key)
            .map_err(RuntimeError::before_effect)?;
        let (expected_revision, next_version) = if create {
            if input.expected_revision.is_some() || previous.is_some() {
                return Err(RuntimeError::before_effect(anyhow::anyhow!(
                    "workflow already exists or unexpected revision supplied"
                )));
            }
            (None, 1)
        } else {
            let previous = previous.as_ref().ok_or_else(|| {
                RuntimeError::before_effect(anyhow::anyhow!("workflow does not exist"))
            })?;
            let expected = input.expected_revision.ok_or_else(|| {
                RuntimeError::before_effect(anyhow::anyhow!(
                    "workflow update requires expected_revision"
                ))
            })?;
            if previous.revision != expected {
                return Err(RuntimeError::before_effect(anyhow::anyhow!(
                    "workflow revision conflict; reload the committed head"
                )));
            }
            let version = previous
                .value
                .get("version")
                .and_then(Value::as_u64)
                .ok_or_else(|| {
                    RuntimeError::before_effect(anyhow::anyhow!(
                        "committed workflow head has no version"
                    ))
                })?;
            (
                Some(expected),
                version.checked_add(1).ok_or_else(|| {
                    RuntimeError::before_effect(anyhow::anyhow!("workflow version exhausted"))
                })?,
            )
        };
        let (catalog_revision, nodes, _, authorized, _) =
            self.discover_scope(ctx, None).await?;
        workflow.version = next_version;
        if workflow.catalog_revision.is_empty() {
            workflow.catalog_revision = catalog_revision.clone();
        }
        if workflow.policy_revision == 0 {
            workflow.policy_revision = POLICY_REVISION;
        }
        if workflow.status != og::DefinitionStatus::Enabled {
            return Err(RuntimeError::before_effect(anyhow::anyhow!(
                "a newly authored workflow version must be enabled"
            )));
        }
        if workflow.catalog_revision != catalog_revision
            || workflow.policy_revision != POLICY_REVISION
        {
            return Err(RuntimeError::before_effect(anyhow::anyhow!(
                "workflow catalog/policy pins are stale"
            )));
        }
        let digest = og::content_digest(&workflow)
            .map_err(|error| RuntimeError::before_effect(anyhow::anyhow!(error.to_string())))?;
        if workflow.content_digest.is_empty() {
            workflow.content_digest = digest;
        } else if workflow.content_digest != digest {
            return Err(RuntimeError::before_effect(anyhow::anyhow!(
                "workflow content digest mismatch"
            )));
        }
        og::validate_workflow(&workflow, &nodes, &authorized)
            .map_err(|error| RuntimeError::before_effect(anyhow::anyhow!(error.to_string())))?;
        let writer = core
            .orchestration_writer(ctx.operation, DOMAIN, &head_key)
            .map_err(RuntimeError::before_effect)?;
        ctx.caller
            .authority
            .revalidate()
            .await
            .map_err(|error| RuntimeError::denied(error.to_string()))?;
        let version_key = format!(
            "graph_version:{}:{:020}",
            workflow.workflow_id, next_version
        );
        let version_value = serde_json::to_value(&workflow)?;
        let updated_at = now_rfc3339();
        let head = json!({
            "workflow_id": workflow.workflow_id.clone(),
            "version": next_version,
            "disabled": false,
            "name": workflow.name.clone(),
            "description": workflow.description.clone(),
            "content_digest": workflow.content_digest.clone(),
            "lead_agent": workflow.lead_agent.clone(),
            "component": workflow.component.clone(),
            "catalog_revision": workflow.catalog_revision.clone(),
            "policy_revision": workflow.policy_revision,
            "updated_at": updated_at.clone(),
        });
        let (commit, _) = core
            .orchestration_publish_definition(
                &writer,
                expected_revision,
                head,
                &version_key,
                version_value,
            )
            .map_err(RuntimeError::before_effect)?;
        let scope = orchestration_scope(ctx.caller);
        let mirror_reason = match cozo(ctx.runtime).and_then(|store| {
            mirror_workflow_definition(
                &store,
                &scope,
                &workflow,
                commit.record.revision,
                expected_revision,
                "enabled",
                &updated_at,
            )
        }) {
            Ok(()) => None,
            Err(error) => {
                tracing::warn!(workflow_id = %workflow.workflow_id, %error, "workflow graph Cozo mirror failed; authoritative core record retained and rebuilt on read");
                Some("cozo graph materialization pending refresh".to_string())
            }
        };
        let revision = commit.record.revision;
        let result = WorkflowGraphOutput {
            outcome: WorkflowMethodOutcome::Available,
            head: Some(WorkflowGraphHead {
                workflow_id: workflow.workflow_id.clone(),
                version: workflow.version,
                status: og::DefinitionStatus::Enabled,
                content_digest: workflow.content_digest.clone(),
                lead_agent: workflow
                    .lead_agent
                    .clone()
                    .unwrap_or(og::LeadAgentSelector::Malkovich),
                component: workflow.component.clone(),
                catalog_revision: workflow.catalog_revision.clone(),
                policy_revision: workflow.policy_revision,
                revision,
                updated_at,
            }),
            workflow: Some(workflow),
            revision: Some(revision),
            reason: mirror_reason,
        };
        Ok(super::outcome(
            serde_json::to_value(result)?,
            BackendStateUpdate::Unchanged,
            super::private_scope(ctx),
        ))
    }

    async fn disable(
        &self,
        ctx: &BackendContext<'_>,
        input: DisableWorkflowInput,
    ) -> Result<BackendOutcome, RuntimeError> {
        let core = ctx.runtime.core();
        let state = state_scope(ctx.caller);
        if input.workflow_id.is_empty() || input.workflow_id.contains(':') {
            return Err(RuntimeError::before_effect(anyhow::anyhow!(
                "invalid workflow ID"
            )));
        }
        let key = format!("graph:{}", input.workflow_id);
        let record = core
            .orchestration_get(&state, DOMAIN, &key)
            .map_err(RuntimeError::before_effect)?
            .ok_or_else(|| {
                RuntimeError::before_effect(anyhow::anyhow!("workflow does not exist"))
            })?;
        if record.revision != input.expected_revision {
            return Err(RuntimeError::before_effect(anyhow::anyhow!(
                "workflow revision conflict; reload the committed head"
            )));
        }
        let mut value = record.value;
        let updated_at = now_rfc3339();
        let object = value.as_object_mut().ok_or_else(|| {
            RuntimeError::before_effect(anyhow::anyhow!("workflow head is not an object"))
        })?;
        object.insert("disabled".into(), Value::Bool(true));
        object.insert("updated_at".into(), Value::String(updated_at));
        let writer = core
            .orchestration_writer(ctx.operation, DOMAIN, &key)
            .map_err(RuntimeError::before_effect)?;
        ctx.caller
            .authority
            .revalidate()
            .await
            .map_err(|error| RuntimeError::denied(error.to_string()))?;
        core.orchestration_cas(&writer, Some(input.expected_revision), value)
            .map_err(RuntimeError::before_effect)?;
        let scope = orchestration_scope(ctx.caller);
        let store = cozo(ctx.runtime).map_err(RuntimeError::before_effect)?;
        let (workflow, head) = sync_graph_from_core(
            &store,
            core,
            &scope,
            &input.workflow_id,
        )
        .map_err(RuntimeError::before_effect)?
        .ok_or_else(|| {
            RuntimeError::before_effect(anyhow::anyhow!("workflow disappeared after disable"))
        })?;
        let result = WorkflowGraphOutput {
            outcome: WorkflowMethodOutcome::Available,
            workflow: Some(workflow),
            revision: Some(head.revision),
            head: Some(head),
            reason: Some("workflow disabled; active runs and receipts are preserved".into()),
        };
        Ok(super::outcome(
            serde_json::to_value(result)?,
            BackendStateUpdate::Unchanged,
            super::private_scope(ctx),
        ))
    }

    async fn get_graph_record(
        &self,
        ctx: &BackendContext<'_>,
        id: &str,
    ) -> Result<BackendOutcome, RuntimeError> {
        if id.is_empty() || id.contains(':') || id.len() > 256 {
            return Err(RuntimeError::before_effect(anyhow::anyhow!(
                "invalid workflow ID"
            )));
        }
        let scope = orchestration_scope(ctx.caller);
        let store = cozo(ctx.runtime).map_err(RuntimeError::before_effect)?;
        let synced = sync_graph_from_core(&store, ctx.runtime.core(), &scope, id)
            .map_err(RuntimeError::before_effect)?;
        let result = match synced {
            Some((workflow, head)) => WorkflowGraphOutput {
                outcome: WorkflowMethodOutcome::Available,
                workflow: Some(workflow),
                revision: Some(head.revision),
                head: Some(head),
                reason: None,
            },
            None => WorkflowGraphOutput {
                outcome: WorkflowMethodOutcome::NotFound,
                workflow: None,
                head: None,
                revision: None,
                reason: Some("workflow does not exist".into()),
            },
        };
        Ok(super::outcome(
            serde_json::to_value(result)?,
            BackendStateUpdate::Unchanged,
            super::private_scope(ctx),
        ))
    }

    async fn list_graph_records(
        &self,
        ctx: &BackendContext<'_>,
        input: PageInput,
    ) -> Result<BackendOutcome, RuntimeError> {
        let limit = input.limit.unwrap_or(64).clamp(1, 256) as usize;
        let scope = orchestration_scope(ctx.caller);
        let store = cozo(ctx.runtime).map_err(RuntimeError::before_effect)?;
        let state = state_scope(ctx.caller);
        let fetch = if limit < 256 { limit + 1 } else { 256 };
        let rows = ctx
            .runtime
            .core()
            .orchestration_list(
                &state,
                DOMAIN,
                "graph:",
                input.after.as_deref(),
                fetch,
            )
            .map_err(RuntimeError::before_effect)?;
        let truncated = rows.len() > limit || (limit == 256 && rows.len() == 256);
        let mut workflows = Vec::new();
        let mut next_after = None;
        for (key, _) in rows.into_iter().take(limit) {
            let workflow_id = key.strip_prefix("graph:").unwrap_or(&key);
            if let Some((_, head)) = sync_graph_from_core(
                &store,
                ctx.runtime.core(),
                &scope,
                workflow_id,
            )
            .map_err(RuntimeError::before_effect)?
            {
                workflows.push(head);
            }
            next_after = Some(key);
        }
        let result = WorkflowGraphPage {
            outcome: WorkflowMethodOutcome::Available,
            workflows,
            next_after: if truncated { next_after } else { None },
            truncated,
            reason: None,
        };
        Ok(super::outcome(
            serde_json::to_value(result)?,
            BackendStateUpdate::Unchanged,
            super::private_scope(ctx),
        ))
    }

    // ── Run acceptance ─────────────────────────────────────────────────────

    async fn run_workflow(
        &self,
        ctx: &BackendContext<'_>,
        input: RunWorkflowInput,
    ) -> Result<BackendOutcome, RuntimeError> {
        let core = ctx.runtime.core();
        let state = state_scope(ctx.caller);
        if input.workflow_id.is_empty()
            || input.workflow_id.contains(':')
            || input.workflow_id.len() > 256
        {
            return Err(RuntimeError::before_effect(anyhow::anyhow!(
                "invalid workflow ID"
            )));
        }
        let head_key = format!("graph:{}", input.workflow_id);
        let head = core
            .orchestration_get(&state, DOMAIN, &head_key)
            .map_err(RuntimeError::before_effect)?
            .ok_or_else(|| {
                RuntimeError::before_effect(anyhow::anyhow!("workflow does not exist"))
            })?;
        if head.value.get("disabled").and_then(Value::as_bool) == Some(true) {
            return Err(RuntimeError::before_effect(anyhow::anyhow!(
                "workflow is disabled; new runs and future dispatch are blocked"
            )));
        }
        let head_version = head
            .value
            .get("version")
            .and_then(Value::as_u64)
            .ok_or_else(|| {
                RuntimeError::before_effect(anyhow::anyhow!("workflow head has no version"))
            })?;
        let version = input.workflow_version.unwrap_or(head_version);
        if version == 0 {
            return Err(RuntimeError::before_effect(anyhow::anyhow!(
                "invalid workflow version"
            )));
        }
        let version_key = format!(
            "graph_version:{}:{:020}",
            input.workflow_id, version
        );
        let version_record = core
            .orchestration_get(&state, DOMAIN, &version_key)
            .map_err(RuntimeError::before_effect)?
            .ok_or_else(|| {
                RuntimeError::before_effect(anyhow::anyhow!(
                    "workflow version does not exist"
                ))
            })?;
        let workflow: og::ObjectWorkflow =
            serde_json::from_value(version_record.value).map_err(|error| {
                RuntimeError::before_effect(anyhow::anyhow!(
                    "stored workflow version is invalid: {error}"
                ))
            })?;
        if workflow.workflow_id != input.workflow_id
            || workflow.version != version
        {
            return Err(RuntimeError::before_effect(anyhow::anyhow!(
                "stored workflow version does not match its record pin"
            )));
        }
        let (catalog_revision, nodes, _, authorized, _) =
            self.discover_scope(ctx, None).await?;
        if workflow.catalog_revision != catalog_revision
            || workflow.policy_revision != POLICY_REVISION
        {
            return Err(RuntimeError::before_effect(anyhow::anyhow!(
                "workflow catalog/policy pins are stale"
            )));
        }
        let graph = og::validate_workflow(&workflow, &nodes, &authorized)
            .map_err(|error| RuntimeError::before_effect(anyhow::anyhow!(error.to_string())))?;
        let max_tasks = input.budget_max_tasks.unwrap_or(og::MAX_EXPANDED_TASKS as u32);
        if max_tasks == 0
            || max_tasks as usize > og::MAX_EXPANDED_TASKS
            || graph.nodes.len() > max_tasks as usize
        {
            return Err(RuntimeError::before_effect(anyhow::anyhow!(
                "workflow task budget does not cover the graph or exceeds 64"
            )));
        }
        let _slot = self
            .inner
            .slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| {
                RuntimeError::before_effect(anyhow::anyhow!(
                    "workflow execution capacity exhausted"
                ))
            })?;
        let active_runs = self
            .inner
            .runs
            .lock()
            .map_err(|_| RuntimeError::before_effect(anyhow::anyhow!("workflow owner poisoned")))?
            .len();
        if active_runs >= 64 {
            return Err(RuntimeError::before_effect(anyhow::anyhow!(
                "active workflow run capacity exhausted"
            )));
        }
        let run_id = Uuid::new_v4().to_string();
        let parent_run_id = input.parent_run_id.clone();
        let requested_workstack = match &input.workstack_id {
            Some(workstack_id) => {
                if workstack_id.is_empty()
                    || workstack_id.len() > 256
                    || workstack_id.chars().any(char::is_control)
                {
                    return Err(RuntimeError::before_effect(anyhow::anyhow!(
                        "invalid workstack root ID"
                    )));
                }
                Some(workstack_id.clone())
            }
            None => None,
        };
        let (root_id, workstack_id) = if let Some(parent_id) = &parent_run_id {
            if parent_id.is_empty()
                || parent_id.contains(':')
                || parent_id.len() > 256
            {
                return Err(RuntimeError::before_effect(anyhow::anyhow!(
                    "invalid parent run ID"
                )));
            }
            let parent_key = format!("run:{parent_id}");
            let parent_record = core
                .orchestration_get(&state, DOMAIN, &parent_key)
                .map_err(RuntimeError::before_effect)?
                .ok_or_else(|| {
                    RuntimeError::before_effect(anyhow::anyhow!(
                        "parent workflow run does not exist"
                    ))
                })?;
            let parent_run: og::WorkflowRun = serde_json::from_value(parent_record.value)
                .map_err(|error| {
                    RuntimeError::before_effect(anyhow::anyhow!(
                        "parent workflow run is invalid: {error}"
                    ))
                })?;
            if parent_run.spec.requestor != run_scope(ctx.caller) {
                return Err(RuntimeError::before_effect(anyhow::anyhow!(
                    "parent workflow run belongs to another verified scope"
                )));
            }
            let parent_root = if parent_run.spec.root_id.is_empty() {
                parent_run.run_id.clone()
            } else {
                parent_run.spec.root_id.clone()
            };
            if let Some(requested) = &input.root_id {
                if requested != &parent_root {
                    return Err(RuntimeError::before_effect(anyhow::anyhow!(
                        "child run cannot select a different root budget"
                    )));
                }
            }
            let workstack_id = if let Some(requested) = &requested_workstack {
                if parent_run.spec.workstack_id.as_deref() != Some(requested.as_str()) {
                    return Err(RuntimeError::before_effect(anyhow::anyhow!(
                        "child run cannot attach a different workstack root"
                    )));
                }
                Some(requested.clone())
            } else {
                parent_run.spec.workstack_id.clone()
            };
            (parent_root, workstack_id)
        } else {
            (
                input
                    .root_id
                    .clone()
                    .unwrap_or_else(|| run_id.clone()),
                requested_workstack,
            )
        };
        if root_id.is_empty()
            || root_id.len() > 512
            || root_id.chars().any(char::is_control)
        {
            return Err(RuntimeError::before_effect(anyhow::anyhow!(
                "invalid root request ID"
            )));
        }
        let now = chrono::Utc::now();
        let accepted_at = now.to_rfc3339_opts(chrono::SecondsFormat::Nanos, true);
        let mut deadline = input.deadline_seconds.map(|seconds| {
            now + chrono::Duration::seconds(seconds.min(86_400) as i64)
        });
        if let Some(id) = &workstack_id {
            let parent = linked_workstack(ctx.runtime, ctx.caller, id, &root_id)?;
            require_lead_call(ctx, id, &root_id, parent.lead_agent_id.as_deref())?;
            if parent.workflow_refs.iter().any(|reference| reference.starts_with("parent_run:")) {
                return Err(RuntimeError::denied("workflow child cannot recursively start a workflow"));
            }
            let limit = chrono::DateTime::from_timestamp_millis(parent.budget.deadline_unix_ms)
                .context("invalid workstack deadline")?;
            deadline = Some(deadline.map_or(limit, |deadline| deadline.min(limit)));
        }
        let deadline = deadline.map(|date| date.to_rfc3339_opts(chrono::SecondsFormat::Nanos, true));
        let mut tasks = Vec::with_capacity(graph.topological_order.len());
        for node_id in &graph.topological_order {
            let condition = graph
                .nodes
                .iter()
                .find(|node| &node.node_id == node_id)
                .and_then(|node| node.condition.as_ref())
                .map(enum_text)
                .transpose()?;
            tasks.push(og::WorkflowTask {
                child_workstack: None,
                task_id: Uuid::new_v4().to_string(),
                node_id: node_id.clone(),
                status: og::TaskStatus::PendingDependencies,
                attempts: Vec::new(),
                result: None,
                reason: None,
                checkpoint_id: None,
                condition,
            });
        }
        let reservation_id = format!("wfrun:{}", Uuid::new_v4());
        let lead_selection_required = graph.nodes.iter().any(|node| {
            matches!(node.binding, og::ObjectBinding::AgentRecord { .. })
        });
        let spec = og::WorkflowRunSpec {
            run_id: run_id.clone(),
            workflow: graph.clone(),
            requestor: run_scope(ctx.caller),
            lead_agent: pin_lead(ctx, &graph.lead_agent)?,
            accepted_at: accepted_at.clone(),
            budget_max_tasks: max_tasks,
            budget_deadline: deadline,
            root_id: root_id.clone(),
            parent_run_id: parent_run_id.clone(),
            workstack_id: workstack_id.clone(),
            reservation_id: reservation_id.clone(),
            lead_selection_required,
        };
        let mut run = og::WorkflowRun {
            run_id: run_id.clone(),
            revision: 1,
            status: og::WorkflowRunStatus::Queued,
            pins: og::RunPins {
                workflow_id: graph.workflow_id.clone(),
                workflow_version: graph.version,
                content_digest: graph.content_digest.clone(),
                catalog_revision: graph.catalog_revision.clone(),
                policy_revision: graph.policy_revision,
                schema_hash: None,
            },
            spec,
            tasks,
            results: BTreeMap::new(),
            checkpoint_inputs: BTreeMap::new(),
            ready_nodes: Vec::new(),
            reason: None,
            owner_epoch: self.inner.epoch.clone(),
            updated_at: accepted_at.clone(),
        };
        run.ready_nodes = compute_ready_nodes(&run);
        if run.spec.lead_selection_required || run.ready_nodes.len() > 1 {
            run.spec.lead_selection_required = true;
            run.status = og::WorkflowRunStatus::NeedsReview;
            run.reason = Some(
                "lead selection required; ready nodes recorded for run_workflow_node".into(),
            );
        }
        let value = serde_json::to_value(&run)?;
        if serde_json::to_vec(&value)?.len() > MAX_RUN_RECORD_BYTES {
            return Err(RuntimeError::before_effect(anyhow::anyhow!(
                "workflow run record exceeds capacity"
            )));
        }
        if self.inner.shutting_down.load(Ordering::Acquire) {
            return Err(RuntimeError::before_effect(anyhow::anyhow!(
                "workflow controller is shutting down; run admission refused before durable commit"
            )));
        }
        let cozo_scope = orchestration_scope(ctx.caller);
        let shared_store = cozo(ctx.runtime).map_err(RuntimeError::before_effect)?;
        let node_count = graph.nodes.len() as u32;
        let budget_guard = BudgetGuard::reserve(
            shared_store.clone(),
            cozo_scope.clone(),
            &root_id,
            &reservation_id,
            0,
            0,
            node_count,
        )
        .map_err(RuntimeError::before_effect)?;
        let shared_slot = if run.spec.lead_selection_required {
            SlotGuard::none()
        } else {
            SlotGuard::acquire(
                shared_store.clone(),
                "agent",
                run_id.clone(),
                RUN_AGENT_SLOT_TTL_SECONDS,
            )
            .map_err(RuntimeError::before_effect)?
        };
        let key = format!("run:{run_id}");
        let writer = core
            .orchestration_writer(ctx.operation, DOMAIN, &key)
            .map_err(RuntimeError::before_effect)?;
        ctx.caller
            .authority
            .revalidate()
            .await
            .map_err(|error| RuntimeError::denied(error.to_string()))?;
        core.orchestration_cas(&writer, None, value)
            .map_err(RuntimeError::before_effect)?;
        let reservation = {
            let view = shared_store
                .get_orchestration_budget(&cozo_scope, &root_id)
                .ok()
                .flatten();
            let remaining = view.as_ref().map(|view| view.remaining);
            (remaining, node_count)
        };
        budget_guard.commit();
        if let Err(error) = mirror_run(&shared_store, &cozo_scope, &run) {
            tracing::warn!(run_id = %run.run_id, %error, "workflow run Cozo mirror failed; authoritative core record retained");
        }
        let status_text = enum_text(&run.status).unwrap_or_else(|_| "queued".into());
        let detail = WorkflowActivityDetail {
            root_id: Some(root_id.clone()),
            reservation_id: Some(reservation_id.clone()),
            remaining_budget: reservation.0,
            outcome: Some(status_text.clone()),
            reason: run.reason.clone(),
            ..WorkflowActivityDetail::default()
        };
        if let Err(error) = append_activity(
            &shared_store,
            &cozo_scope,
            &run.pins.workflow_id,
            &run.run_id,
            None,
            None,
            "run.accepted",
            &status_text,
            None,
            None,
            &detail,
            &run.updated_at,
        ) {
            tracing::warn!(run_id = %run.run_id, %error, "workflow run activity Cozo append failed");
        }
        let summary = run_summary(&run, 0, true);
        if run.spec.lead_selection_required {
            drop(shared_slot);
            return Ok(super::outcome(
                serde_json::to_value(summary)?,
                BackendStateUpdate::Unchanged,
                super::private_scope(ctx),
            ));
        }
        let execution = Arc::new(RunExecution {
            run: Mutex::new(run),
            caller: ctx.caller.for_background(),
            operation: ctx.operation.clone(),
            started: AtomicBool::new(false),
            available: AtomicBool::new(true),
            changed: Notify::new(),
            single: None,
            _slot,
            _shared_slot: shared_slot,
        });
        self.inner
            .runs
            .lock()
            .map_err(|_| anyhow::anyhow!("workflow owner poisoned after durable admission"))?
            .insert(run_id.clone(), execution);
        let mut outcome = super::outcome(
            serde_json::to_value(summary)?,
            BackendStateUpdate::Unchanged,
            super::private_scope(ctx),
        );
        outcome.guard = Some(Box::new(RunAdmissionGuard {
            owner: self.inner.clone(),
            id: run_id,
        }));
        Ok(outcome)
    }

    async fn run_workflow_node(
        &self,
        ctx: &BackendContext<'_>,
        input: RunWorkflowNodeInput,
    ) -> Result<BackendOutcome, RuntimeError> {
        if input.run_id.is_empty()
            || input.run_id.contains(':')
            || input.run_id.len() > 256
            || input.node_id.is_empty()
            || input.node_id.len() > 512
            || input.node_id.chars().any(char::is_control)
            || input.expected_revision == 0
        {
            return Err(RuntimeError::before_effect(anyhow::anyhow!(
                "invalid workflow node control input"
            )));
        }
        if self
            .inner
            .runs
            .lock()
            .map_err(|_| RuntimeError::before_effect(anyhow::anyhow!("workflow owner poisoned")))?
            .contains_key(&input.run_id)
        {
            return Err(RuntimeError::before_effect(anyhow::anyhow!(
                "workflow run already has an active owner"
            )));
        }
        let core = ctx.runtime.core();
        let state = state_scope(ctx.caller);
        let scope = orchestration_scope(ctx.caller);
        let store = cozo(ctx.runtime).map_err(RuntimeError::before_effect)?;
        let mut run = sync_run_from_core(&store, core, &scope, &input.run_id)
            .map_err(RuntimeError::before_effect)?
            .ok_or_else(|| {
                RuntimeError::before_effect(anyhow::anyhow!("workflow run does not exist"))
            })?;
        if run.spec.requestor != run_scope(ctx.caller) {
            return Err(RuntimeError::before_effect(anyhow::anyhow!(
                "workflow run belongs to another verified scope"
            )));
        }
        let durable_root = if run.spec.root_id.is_empty() {
            run.run_id.clone()
        } else {
            run.spec.root_id.clone()
        };
        if let Some(requested_root) = &input.root_id {
            if requested_root != &durable_root {
                return Err(RuntimeError::before_effect(anyhow::anyhow!(
                    "workflow node control root differs from the durable run root"
                )));
            }
        }
        if let Some(requested_workstack) = &input.workstack_id {
            if run.spec.workstack_id.as_deref() != Some(requested_workstack.as_str()) {
                return Err(RuntimeError::before_effect(anyhow::anyhow!(
                    "workflow node control workstack differs from the durable run linkage"
                )));
            }
        }
        if let Some(parent_run_id) = &run.spec.parent_run_id {
            let parent_record = core
                .orchestration_get(
                    &state,
                    DOMAIN,
                    &format!("run:{parent_run_id}"),
                )
                .map_err(RuntimeError::before_effect)?
                .ok_or_else(|| {
                    RuntimeError::before_effect(anyhow::anyhow!(
                        "parent workflow run disappeared"
                    ))
                })?;
            let parent_run: og::WorkflowRun = serde_json::from_value(parent_record.value)
                .map_err(|error| {
                    RuntimeError::before_effect(anyhow::anyhow!(
                        "parent workflow run is invalid: {error}"
                    ))
                })?;
            let parent_root = if parent_run.spec.root_id.is_empty() {
                parent_run.run_id.clone()
            } else {
                parent_run.spec.root_id.clone()
            };
            if parent_run.spec.requestor != run_scope(ctx.caller)
                || parent_root != durable_root
                || parent_run.spec.workstack_id != run.spec.workstack_id
            {
                return Err(RuntimeError::before_effect(anyhow::anyhow!(
                    "workflow run parent linkage no longer matches durable root/workstack authority"
                )));
            }
        }
        if run.status.terminal() {
            return Err(RuntimeError::before_effect(anyhow::anyhow!(
                "workflow run is terminal"
            )));
        }
        if run.status != og::WorkflowRunStatus::NeedsReview {
            return Err(RuntimeError::before_effect(anyhow::anyhow!(
                "workflow run is not awaiting explicit lead node selection"
            )));
        }
        if run.revision != input.expected_revision {
            return Err(RuntimeError::before_effect(anyhow::anyhow!(
                "workflow run revision conflict; reload the committed run"
            )));
        }
        if let Some(child) = waiting_child(&run) {
            if child.node_id != input.node_id {
                return Err(RuntimeError::denied("agent child is still pending"));
            }
            return settle_child(ctx, run, &input).await;
        }
        if let Some(id) = &run.spec.workstack_id {
            linked_workstack(ctx.runtime, ctx.caller, id, &durable_root)?;
        }
        let lead = pin_lead(ctx, &run.spec.lead_agent)?;
        let og::LeadAgentSelector::Explicit { agent_id } = &lead else {
            return Err(RuntimeError::denied("workflow lead is unavailable"));
        };
        require_lead_call(
            ctx,
            run.spec.workstack_id.as_deref().unwrap_or(&run.run_id),
            &durable_root,
            Some(agent_id),
        )?;
        require_live_graph(ctx.runtime, ctx.caller, &run)?;
        let ready = compute_ready_nodes(&run);
        if !run.ready_nodes.contains(&input.node_id) || !ready.contains(&input.node_id) {
            return Err(RuntimeError::before_effect(anyhow::anyhow!(
                "node is not deterministically ready in this run revision"
            )));
        }
        let node = run
            .spec
            .workflow
            .nodes
            .iter()
            .find(|node| node.node_id == input.node_id)
            .cloned()
            .ok_or_else(|| {
                RuntimeError::before_effect(anyhow::anyhow!("workflow node does not exist"))
            })?;
        if self.inner.shutting_down.load(Ordering::Acquire) {
            return Err(RuntimeError::before_effect(anyhow::anyhow!(
                "workflow controller is shutting down; node control refused before durable mutation"
            )));
        }
        self.revalidate_node(ctx, &node).await?;
        if let Some(pending) = pending_gate(&run, &node)? {
            park_at_gate(ctx.runtime, ctx.operation, &mut run, pending)?;
            return Ok(super::outcome(
                serde_json::to_value(run_summary(&run, 1, false))?,
                BackendStateUpdate::Unchanged,
                super::private_scope(ctx),
            ));
        }
        if self.inner.shutting_down.load(Ordering::Acquire) {
            return Err(RuntimeError::before_effect(anyhow::anyhow!(
                "workflow controller is shutting down; node control refused before lease commit"
            )));
        }
        let _slot = self
            .inner
            .slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| {
                RuntimeError::before_effect(anyhow::anyhow!(
                    "workflow execution capacity exhausted"
                ))
            })?;
        let shared_slot = SlotGuard::acquire(
            store.clone(),
            "agent",
            run.run_id.clone(),
            RUN_AGENT_SLOT_TTL_SECONDS,
        )
        .map_err(RuntimeError::before_effect)?;
        let dispatch = lease_node(ctx.runtime, ctx.operation, &mut run, &node, &self.inner.epoch)?;
        let summary = run_summary(&run, 0, true);
        let execution = Arc::new(RunExecution {
            run: Mutex::new(run),
            caller: ctx.caller.for_background(),
            operation: ctx.operation.clone(),
            started: AtomicBool::new(false),
            available: AtomicBool::new(true),
            changed: Notify::new(),
            single: Some(dispatch),
            _slot,
            _shared_slot: shared_slot,
        });
        self.inner
            .runs
            .lock()
            .map_err(|_| anyhow::anyhow!("workflow owner poisoned after durable admission"))?
            .insert(input.run_id.clone(), execution);
        let mut outcome = super::outcome(
            serde_json::to_value(summary)?,
            BackendStateUpdate::Unchanged,
            super::private_scope(ctx),
        );
        outcome.guard = Some(Box::new(RunAdmissionGuard {
            owner: self.inner.clone(),
            id: input.run_id,
        }));
        Ok(outcome)
    }

    async fn revalidate_node(
        &self,
        ctx: &BackendContext<'_>,
        node: &og::ObjectNode,
    ) -> Result<(), RuntimeError> {
        if let Some(stage) = &node.catalog_stage {
            crate::runtime_cognitive::admit_catalog_stage(ctx, &stage.method).await?;
        }
        let (_, discovered, _, authorized, _) =
            self.discover_scope(ctx, Some(&node.plugin_id)).await?;
        let capability = match &node.binding {
            og::ObjectBinding::Operation { required_capability, .. }
            | og::ObjectBinding::AgentRecord { required_capability, .. } => required_capability,
            og::ObjectBinding::ReadProperty { read_capability, .. } => read_capability,
        };
        if !authorized.contains(capability) || !discovered.iter().any(|candidate| {
            candidate.object_path == node.object_path
                && candidate.schema_hash == node.schema_hash
                && candidate.schema_version == node.schema_version
                && candidate.policy_revision == node.policy_revision
                && candidate.binding == node.binding
                && candidate.input_ports == node.input_ports
                && candidate.output_ports == node.output_ports
        }) {
            return Err(RuntimeError::denied("workflow node pin stale or no longer authorized"));
        }
        Ok(())
    }

    pub(super) async fn after_commit(
        &self,
        ctx: &BackendContext<'_>,
        method: &str,
        result: &Value,
    ) -> Result<(), RuntimeError> {
        if method == "start_workflow" {
            return self.after_commit_legacy(ctx, result).await;
        }
        if !matches!(
            method,
            "run_workflow" | "resume_checkpoint" | "run_workflow_node"
                | "resume_workflow_run" | "cancel_workflow_run"
        ) {
            return Ok(());
        }
        let run_id = result["run_id"]
            .as_str()
            .context("workflow commit omitted run ID")?;
        if matches!(method, "resume_workflow_run" | "cancel_workflow_run") {
            if !self.run_owned(run_id) {
                notify_after_release(ctx, run_id)?;
            }
            return Ok(());
        }
        let execution = self
            .inner
            .runs
            .lock()
            .map_err(|_| anyhow::anyhow!("workflow owner poisoned"))?
            .get(run_id)
            .cloned();
        let Some(execution) = execution else {
            return notify_after_release(ctx, run_id);
        };
        {
            let run = execution.run.lock().await;
            if run.spec.requestor != run_scope(ctx.caller) {
                return Err(RuntimeError::denied(
                    "workflow committed caller differs",
                ));
            }
        }
        ctx.caller
            .authority
            .revalidate()
            .await
            .map_err(|error| RuntimeError::denied(error.to_string()))?;
        super::require(
            !execution.started.swap(true, Ordering::AcqRel),
            "workflow run owner already started",
        )?;
        let runner = self.clone();
        let runtime = ctx.runtime.clone();
        let id = run_id.to_owned();
        let release = ctx.runtime.root_release(ctx.caller)?;
        tokio::spawn(async move {
            release.wait().await;
            let result = if let Some(dispatch) = &execution.single {
                runner.execute_single_node(&runtime, &execution, dispatch).await
            } else {
                runner.execute_run(&runtime, &execution).await
            };
            if let Err(error) = result {
                execution.available.store(false, Ordering::Release);
                let mut run = execution.run.lock().await;
                let mut fenced = run.clone();
                let mut uncertain = false;
                for task in &mut fenced.tasks {
                    if let Some(attempt) = task.attempts.last_mut().filter(|attempt| {
                        attempt.status == og::TaskStatus::Running && attempt.receipt.is_none()
                    }) {
                        attempt.status = if attempt.operation_id.is_some() {
                            uncertain = true;
                            og::TaskStatus::OutcomeUnknown
                        } else {
                            og::TaskStatus::Interrupted
                        };
                        task.status = attempt.status;
                    }
                }
                fenced.status = if uncertain {
                    og::WorkflowRunStatus::OutcomeUnknown
                } else {
                    og::WorkflowRunStatus::Interrupted
                };
                fenced.reason = Some("workflow owner stopped; retained original attempts, no replay".into());
                match commit_transition(&runtime, &execution.operation, &mut fenced, None) {
                    Ok(()) => *run = fenced,
                    Err(fence_error) => tracing::error!(run_id = %id, %fence_error, "workflow fence unavailable"),
                }
                tracing::error!(run_id = %id, %error, "workflow run stopped with retained durable phase; never auto-replay");
            }
            runner
                .inner
                .runs
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .remove(&id);
            let caller = execution.caller.for_background();
            drop(execution);
            notify_workflow(&runtime, &caller, &id).await;
        });
        Ok(())
    }

    async fn after_commit_legacy(
        &self,
        ctx: &BackendContext<'_>,
        result: &Value,
    ) -> Result<(), RuntimeError> {
        let id = result["execution_id"]
            .as_str()
            .context("workflow commit omitted execution ID")?;
        let execution = self
            .inner
            .active
            .lock()
            .map_err(|_| anyhow::anyhow!("workflow owner poisoned"))?
            .get(id)
            .cloned()
            .context("workflow admission owner disappeared after commit")?;
        super::require(
            scope(&execution.caller) == scope(ctx.caller),
            "workflow committed caller differs",
        )?;
        ctx.caller
            .authority
            .revalidate()
            .await
            .map_err(|error| RuntimeError::denied(error.to_string()))?;
        super::require(
            !execution.started.swap(true, Ordering::AcqRel),
            "workflow owner already started",
        )?;
        let runner = self.clone();
        let runtime = ctx.runtime.clone();
        let id = id.to_owned();
        let release = ctx.runtime.root_release(ctx.caller)?;
        tokio::spawn(async move {
            release.wait().await;
            if let Err(error) = runner.execute(&runtime, &execution).await {
                execution.available.store(false, Ordering::Release);
                execution.changed.notify_one();
                tracing::error!(execution_id = %id, %error, "workflow stopped with retained durable phase; never auto-replay");
            }
            runner
                .inner
                .active
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .remove(&id);
        });
        Ok(())
    }

    // ── Run observation ────────────────────────────────────────────────────

    async fn get_run(
        &self,
        ctx: &BackendContext<'_>,
        id: &str,
    ) -> Result<BackendOutcome, RuntimeError> {
        if id.is_empty() || id.contains(':') || id.len() > 256 {
            return Err(RuntimeError::before_effect(anyhow::anyhow!(
                "invalid run ID"
            )));
        }
        let scope = orchestration_scope(ctx.caller);
        let store = cozo(ctx.runtime).map_err(RuntimeError::before_effect)?;
        let run = sync_run_from_core(&store, ctx.runtime.core(), &scope, id)
            .map_err(RuntimeError::before_effect)?
            .ok_or_else(|| RuntimeError::before_effect(anyhow::anyhow!("run does not exist")))?;
        if run.spec.requestor != run_scope(ctx.caller) {
            return Err(RuntimeError::denied("workflow run is outside this scope"));
        }
        let owned = self.run_owned(&run.run_id);
        let summary = run_summary(&run, pending_checkpoint_count(&run), owned);
        Ok(super::outcome(
            serde_json::to_value(summary)?,
            BackendStateUpdate::Unchanged,
            super::private_scope(ctx),
        ))
    }

    async fn list_runs(
        &self,
        ctx: &BackendContext<'_>,
        input: PageInput,
    ) -> Result<BackendOutcome, RuntimeError> {
        let limit = input.limit.unwrap_or(64).clamp(1, 256) as usize;
        let scope = orchestration_scope(ctx.caller);
        let store = cozo(ctx.runtime).map_err(RuntimeError::before_effect)?;
        let state = state_scope(ctx.caller);
        let fetch = if limit < 256 { limit + 1 } else { 256 };
        let rows = ctx
            .runtime
            .core()
            .orchestration_list(&state, DOMAIN, "run:", input.after.as_deref(), fetch)
            .map_err(RuntimeError::before_effect)?;
        let truncated = rows.len() > limit || (limit == 256 && rows.len() == 256);
        let mut runs = Vec::with_capacity(rows.len().min(limit));
        let mut next_after = None;
        for (key, _) in rows.into_iter().take(limit) {
            let run_id = key.strip_prefix("run:").unwrap_or(&key);
            if let Some(run) = sync_run_from_core(&store, ctx.runtime.core(), &scope, run_id)
                .map_err(RuntimeError::before_effect)?
            {
                if run.spec.requestor == run_scope(ctx.caller) {
                    let owned = self.run_owned(&run.run_id);
                    runs.push(run_summary(&run, pending_checkpoint_count(&run), owned));
                }
            }
            next_after = Some(key);
        }
        let result = WorkflowRunPage {
            outcome: WorkflowMethodOutcome::Available,
            runs,
            next_after: if truncated { next_after } else { None },
            truncated,
            reason: None,
        };
        Ok(super::outcome(
            serde_json::to_value(result)?,
            BackendStateUpdate::Unchanged,
            super::private_scope(ctx),
        ))
    }

    fn run_owned(&self, run_id: &str) -> bool {
        self.inner
            .runs
            .lock()
            .map(|runs| {
                runs.get(run_id).is_some_and(|execution| {
                    execution.started.load(Ordering::Acquire)
                        && execution.available.load(Ordering::Acquire)
                })
            })
            .unwrap_or(false)
    }

    // ── Run control ────────────────────────────────────────────────────────

    async fn control_run(
        &self,
        ctx: &BackendContext<'_>,
        method: &str,
        input: RunControlInput,
    ) -> Result<BackendOutcome, RuntimeError> {
        if input.run_id.is_empty() || input.run_id.contains(':') || input.run_id.len() > 256 {
            return Err(RuntimeError::before_effect(anyhow::anyhow!(
                "invalid run ID"
            )));
        }
        let execution = self
            .inner
            .runs
            .lock()
            .map_err(|_| RuntimeError::before_effect(anyhow::anyhow!("workflow owner poisoned")))?
            .get(&input.run_id)
            .cloned();
        let Some(execution) = execution else {
            return self
                .control_run_ownerless(
                    ctx,
                    method,
                    RunControlInput {
                        run_id: input.run_id.clone(),
                        force: input.force,
                    },
                )
                .await;
        };
        let mut run = execution.run.lock().await;
        if run.spec.requestor != run_scope(ctx.caller) {
            return Err(RuntimeError::before_effect(anyhow::anyhow!(
                "run belongs to another verified scope"
            )));
        }
        ctx.caller
            .authority
            .revalidate()
            .await
            .map_err(|error| RuntimeError::denied(error.to_string()))?;
        let (next, next_reason) =
            control_next_status(method, &run, input.force, true)?;
        let mut candidate = run.clone();
        candidate.status = next;
        candidate.reason = next_reason;
        let gate = cancel_pending_gate(ctx, &mut candidate)?;
        commit_transition(ctx.runtime, ctx.operation, &mut candidate, gate.as_ref())?;
        *run = candidate;
        let summary = run_summary(&run, pending_checkpoint_count(&run), true);
        drop(run);
        execution.changed.notify_one();
        Ok(super::outcome(
            serde_json::to_value(summary)?,
            BackendStateUpdate::Unchanged,
            super::private_scope(ctx),
        ))
    }

    async fn control_run_ownerless(
        &self,
        ctx: &BackendContext<'_>,
        method: &str,
        input: RunControlInput,
    ) -> Result<BackendOutcome, RuntimeError> {
        let scope = orchestration_scope(ctx.caller);
        let store = cozo(ctx.runtime).map_err(RuntimeError::before_effect)?;
        let run = sync_run_from_core(&store, ctx.runtime.core(), &scope, &input.run_id)
            .map_err(RuntimeError::before_effect)?
            .ok_or_else(|| {
                RuntimeError::before_effect(anyhow::anyhow!("workflow run does not exist"))
            })?;
        if run.spec.requestor != run_scope(ctx.caller) {
            return Err(RuntimeError::before_effect(anyhow::anyhow!(
                "run belongs to another verified scope"
            )));
        }
        ctx.caller
            .authority
            .revalidate()
            .await
            .map_err(|error| RuntimeError::denied(error.to_string()))?;
        let (next, next_reason) =
            control_next_status(method, &run, input.force, false)?;
        let mut candidate = run;
        candidate.status = next;
        candidate.reason = next_reason;
        if method == "resume_workflow_run" {
            candidate.spec.lead_selection_required = true;
        }
        let gate = cancel_pending_gate(ctx, &mut candidate)?;
        commit_transition(ctx.runtime, ctx.operation, &mut candidate, gate.as_ref())?;
        let summary = run_summary(&candidate, pending_checkpoint_count(&candidate), false);
        Ok(super::outcome(
            serde_json::to_value(summary)?,
            BackendStateUpdate::Unchanged,
            super::private_scope(ctx),
        ))
    }

    // ── Pending checkpoints ────────────────────────────────────────────────

    async fn list_pending_checkpoints(
        &self,
        ctx: &BackendContext<'_>,
        input: PageInput,
    ) -> Result<BackendOutcome, RuntimeError> {
        let limit = input.limit.unwrap_or(64).clamp(1, 256) as usize;
        let state = state_scope(ctx.caller);
        let grants = ctx.runtime.current_grants(ctx.caller).await?;
        let fetch = if limit < 256 { limit + 1 } else { 256 };
        let rows = ctx
            .runtime
            .core()
            .orchestration_list(
                &state,
                DOMAIN,
                "checkpoint:",
                input.after.as_deref(),
                fetch,
            )
            .map_err(RuntimeError::before_effect)?;
        let truncated = rows.len() > limit || (limit == 256 && rows.len() == 256);
        let mut checkpoints = Vec::new();
        let mut next_after = None;
        for (key, record) in rows.into_iter().take(limit) {
            let gate: og::PendingCheckpoint = serde_json::from_value(record.value)?;
            if gate.status == og::CheckpointStatus::Pending && gate.requester_scope == run_scope(ctx.caller)
                && gate.revision == record.revision && grants.contains(&gate.approver_capability)
            {
                let run = scoped_run(ctx.runtime, ctx.caller, &gate.run_id)?;
                if !run.status.terminal() && run.tasks.iter().any(|task| {
                    active_gate(task) && task.task_id == gate.task_id
                        && task.checkpoint_id.as_ref() == Some(&gate.checkpoint_id)
                }) {
                    checkpoints.push(WorkflowCheckpointPreview {
                        checkpoint_id: gate.checkpoint_id,
                        run_id: gate.run_id,
                        task_id: gate.task_id,
                        node_id: gate.node_id,
                        revision: gate.revision,
                        kind: gate.kind,
                        response_schema: gate.response_schema,
                        approver_capability: gate.approver_capability,
                        prior_receipts: gate.prior_receipts,
                        preview: gate.preview,
                        created_at: gate.created_at,
                    });
                }
            }
            next_after = Some(key);
        }
        let result = WorkflowCheckpointPage {
            outcome: WorkflowMethodOutcome::Available,
            checkpoints,
            next_after: if truncated { next_after } else { None },
            truncated,
            reason: None,
        };
        Ok(super::outcome(
            serde_json::to_value(result)?,
            BackendStateUpdate::Unchanged,
            super::private_scope(ctx),
        ))
    }

    async fn resume_checkpoint(
        &self,
        ctx: &BackendContext<'_>,
        input: ResumeCheckpointInput,
    ) -> Result<BackendOutcome, RuntimeError> {
        if input.checkpoint_id.is_empty()
            || input.checkpoint_id.contains(':')
            || input.checkpoint_id.len() > 256
        {
            return Err(RuntimeError::before_effect(anyhow::anyhow!(
                "invalid checkpoint ID"
            )));
        }
        let core = ctx.runtime.core();
        let state = state_scope(ctx.caller);
        let checkpoint_key = format!("checkpoint:{}", input.checkpoint_id);
        let record = core
            .orchestration_get(&state, DOMAIN, &checkpoint_key)
            .map_err(RuntimeError::before_effect)?
            .ok_or_else(|| {
                RuntimeError::before_effect(anyhow::anyhow!("checkpoint does not exist"))
            })?;
        let checkpoint: og::PendingCheckpoint =
            serde_json::from_value(record.value).map_err(|error| {
                RuntimeError::before_effect(anyhow::anyhow!(
                    "checkpoint record invalid: {error}"
                ))
            })?;
        if checkpoint.status != og::CheckpointStatus::Pending {
            return Err(RuntimeError::before_effect(anyhow::anyhow!(
                "checkpoint is already consumed or cancelled"
            )));
        }
        if record.revision != checkpoint.revision || input.expected_revision != checkpoint.revision {
            return Err(RuntimeError::before_effect(anyhow::anyhow!(
                "checkpoint revision conflict or stale locator"
            )));
        }
        if checkpoint.requester_scope != run_scope(ctx.caller) {
            return Err(RuntimeError::before_effect(anyhow::anyhow!(
                "checkpoint belongs to another verified scope"
            )));
        }
        ctx.caller
            .authority
            .revalidate()
            .await
            .map_err(|error| RuntimeError::denied(error.to_string()))?;
        ctx.runtime
            .require_capability(ctx.caller, &checkpoint.approver_capability)
            .await?;
        match (checkpoint.kind, &input.decision) {
            (og::CheckpointKind::Approval, og::CheckpointDecision::Approve)
            | (og::CheckpointKind::Approval, og::CheckpointDecision::Reject)
            | (og::CheckpointKind::Approval, og::CheckpointDecision::Cancel)
            | (og::CheckpointKind::Input, og::CheckpointDecision::Cancel) => {}
            (og::CheckpointKind::Input, og::CheckpointDecision::Input { value }) => {
                let schema = checkpoint.response_schema.as_ref().ok_or_else(|| {
                    RuntimeError::before_effect(anyhow::anyhow!(
                        "input checkpoint has no response schema"
                    ))
                })?;
                let validator = op_state_store::exact_schema::compile_method_schema(schema)
                    .map_err(|error| RuntimeError::before_effect(error.into()))?;
                if validator.validate(value).is_err() {
                    return Err(RuntimeError::before_effect(anyhow::anyhow!(
                        "checkpoint input does not satisfy its response schema; checkpoint stays pending"
                    )));
                }
            }
            _ => {
                return Err(RuntimeError::before_effect(anyhow::anyhow!(
                    "decision does not match checkpoint kind; checkpoint stays pending"
                )));
            }
        }
        let run_key = format!("run:{}", checkpoint.run_id);
        let run_record = core
            .orchestration_get(&state, DOMAIN, &run_key)
            .map_err(RuntimeError::before_effect)?
            .ok_or_else(|| {
                RuntimeError::before_effect(anyhow::anyhow!("checkpoint run does not exist"))
            })?;
        let mut run: og::WorkflowRun = serde_json::from_value(run_record.value)
            .map_err(|error| RuntimeError::before_effect(anyhow::anyhow!("run invalid: {error}")))?;
        if run.spec.requestor != run_scope(ctx.caller) {
            return Err(RuntimeError::before_effect(anyhow::anyhow!(
                "checkpoint run belongs to another verified scope"
            )));
        }
        if run.status != og::WorkflowRunStatus::NeedsReview || run_record.revision != run.revision
            || checkpoint.domain != DOMAIN || checkpoint.checkpoint_id != input.checkpoint_id
            || !run.tasks.iter().any(|task| {
                task.task_id == checkpoint.task_id && task.node_id == checkpoint.node_id
                    && task.status == og::TaskStatus::NeedsReview
                    && task.checkpoint_id.as_deref() == Some(&checkpoint.checkpoint_id)
                    && task.attempts.is_empty()
            })
        {
            return Err(RuntimeError::denied("checkpoint is not the active run continuation"));
        }
        if self
            .inner
            .runs
            .lock()
            .map_err(|_| RuntimeError::before_effect(anyhow::anyhow!("workflow owner poisoned")))?
            .contains_key(&run.run_id)
        {
            return Err(RuntimeError::before_effect(anyhow::anyhow!(
                "checkpoint run already has an active owner"
            )));
        }
        if og::pending_hash(&json!(&run.spec.workflow.content_digest))
            .map_err(|error| RuntimeError::before_effect(anyhow::anyhow!(error.to_string())))?
            != checkpoint.pending_plan_hash
        {
            return Err(RuntimeError::before_effect(anyhow::anyhow!(
                "checkpoint plan changed since it was presented"
            )));
        }
        let node = run
            .spec
            .workflow
            .nodes
            .iter()
            .find(|node| node.node_id == checkpoint.node_id)
            .cloned()
            .ok_or_else(|| {
                RuntimeError::before_effect(anyhow::anyhow!("checkpoint node disappeared"))
            })?;
        let cancelled = matches!(
            &input.decision,
            og::CheckpointDecision::Cancel | og::CheckpointDecision::Reject
        );
        if !cancelled {
            require_live_graph(ctx.runtime, ctx.caller, &run).map_err(RuntimeError::before_effect)?;
            if let Some(id) = &run.spec.workstack_id {
                linked_workstack(ctx.runtime, ctx.caller, id, &run.spec.root_id)?;
            }
            self.revalidate_node(ctx, &node).await?;
            if gate_arguments_hash(&run, &node).map_err(RuntimeError::before_effect)?
                != checkpoint.arguments_hash
                || !run.tasks.iter().flat_map(|task| &task.attempts)
                    .filter_map(|attempt| attempt.receipt.as_ref()).eq(&checkpoint.prior_receipts)
            {
                return Err(RuntimeError::denied("checkpoint inputs or receipt chain changed"));
            }
            if let og::CheckpointDecision::Input { value } = &input.decision {
                run.checkpoint_inputs.insert(node.node_id.clone(), value.clone());
            }
            // Validate the fully resolved port binding and byte bound before
            // consuming the only pending revision. Invalid input stays pending.
            resolved_arguments(&run, &node).map_err(RuntimeError::before_effect)?;
        }
        if self.inner.shutting_down.load(Ordering::Acquire) {
            return Err(RuntimeError::before_effect(anyhow::anyhow!(
                "workflow controller is shutting down; checkpoint consumption refused"
            )));
        }
        let mut consumed = checkpoint;
        consumed.revision = consumed.revision.checked_add(1).context("checkpoint revision exhausted")?;
        consumed.consumed_at = Some(now_rfc3339());
        consumed.consumed_decision = Some(input.decision);
        let task = run.tasks.iter_mut().find(|task| task.task_id == consumed.task_id)
            .context("checkpoint task disappeared")?;
        if cancelled {
            consumed.status = og::CheckpointStatus::Cancelled;
            task.status = og::TaskStatus::Skipped;
            task.reason = Some("checkpoint cancelled".into());
            run.status = og::WorkflowRunStatus::Cancelled;
            run.reason = Some("checkpoint cancelled by verified approver".into());
        } else {
            consumed.status = og::CheckpointStatus::Consumed;
            task.status = og::TaskStatus::Ready;
            task.reason = None;
            advance_run(&mut run);
        }
        let slots = if run.status == og::WorkflowRunStatus::Queued {
            let permit = self.inner.slots.clone().try_acquire_owned()
                .map_err(|_| RuntimeError::before_effect(anyhow::anyhow!("workflow capacity exhausted")))?;
            let shared = SlotGuard::acquire(cozo(ctx.runtime)?, "agent",
                run.run_id.clone(), RUN_AGENT_SLOT_TTL_SECONDS).map_err(RuntimeError::before_effect)?;
            Some((permit, shared))
        } else {
            None
        };
        ctx.caller.authority.revalidate().await.map_err(|error| RuntimeError::denied(error.to_string()))?;
        commit_transition(ctx.runtime, ctx.operation, &mut run, Some(&consumed))
            .map_err(RuntimeError::before_effect)?;
        let mut outcome = super::outcome(
            serde_json::to_value(run_summary(&run, 0, slots.is_some()))?,
            BackendStateUpdate::Unchanged,
            super::private_scope(ctx),
        );
        if let Some((permit, shared)) = slots {
            let id = run.run_id.clone();
            let execution = Arc::new(RunExecution {
                run: Mutex::new(run),
                caller: ctx.caller.for_background(),
                operation: ctx.operation.clone(),
                started: AtomicBool::new(false),
                available: AtomicBool::new(true),
                changed: Notify::new(),
                single: None,
                _slot: permit,
                _shared_slot: shared,
            });
            self.inner.runs.lock().map_err(|_| anyhow::anyhow!("workflow owner poisoned"))?
                .insert(id.clone(), execution);
            outcome.guard = Some(Box::new(RunAdmissionGuard { owner: self.inner.clone(), id }));
        }
        Ok(outcome)
    }

    // ── Activity observation ──────────────────────────────────────────────

    async fn list_activity(
        &self,
        ctx: &BackendContext<'_>,
        input: WorkflowActivityInput,
    ) -> Result<BackendOutcome, RuntimeError> {
        if let Some(run_id) = &input.run_id {
            if run_id.is_empty() || run_id.contains(':') || run_id.len() > 256 {
                return Err(RuntimeError::before_effect(anyhow::anyhow!(
                    "invalid run ID"
                )));
            }
        }
        if let Some(workflow_id) = &input.workflow_id {
            if workflow_id.is_empty() || workflow_id.contains(':') || workflow_id.len() > 256 {
                return Err(RuntimeError::before_effect(anyhow::anyhow!(
                    "invalid workflow ID"
                )));
            }
        }
        if let Some(after_run_id) = &input.after_run_id {
            if after_run_id.is_empty()
                || after_run_id.contains(':')
                || after_run_id.len() > 256
            {
                return Err(RuntimeError::before_effect(anyhow::anyhow!(
                    "invalid workflow activity cursor run ID"
                )));
            }
        }
        if input.after_sequence.is_some()
            && input.run_id.is_none()
            && input.after_run_id.is_none()
        {
            return Err(RuntimeError::before_effect(anyhow::anyhow!(
                "workflow activity page cursor requires run_id or after_run_id"
            )));
        }
        let limit = input.limit.unwrap_or(64).clamp(1, 256) as usize;
        let scope = orchestration_scope(ctx.caller);
        let store = cozo(ctx.runtime).map_err(RuntimeError::before_effect)?;
        let state = state_scope(ctx.caller);
        if let Some(run_id) = &input.run_id {
            if let Some(run) =
                sync_run_from_core(&store, ctx.runtime.core(), &scope, run_id)
                    .map_err(RuntimeError::before_effect)?
            {
                ensure_activity_rebuilt(&store, &scope, &run)
                    .map_err(RuntimeError::before_effect)?;
            }
        } else {
            let rows = ctx
                .runtime
                .core()
                .orchestration_list(&state, DOMAIN, "run:", None, 64)
                .map_err(RuntimeError::before_effect)?;
            for (key, _) in rows {
                let run_id = key.strip_prefix("run:").unwrap_or(&key);
                if let Some(run) =
                    sync_run_from_core(&store, ctx.runtime.core(), &scope, run_id)
                        .map_err(RuntimeError::before_effect)?
                {
                    if input
                        .workflow_id
                        .as_ref()
                        .is_none_or(|workflow_id| workflow_id == &run.pins.workflow_id)
                    {
                        ensure_activity_rebuilt(&store, &scope, &run)
                            .map_err(RuntimeError::before_effect)?;
                    }
                }
            }
        }
        let fetch = if limit < 256 { limit + 1 } else { 256 };
        let rows = store
            .list_workflow_activity(
                &scope,
                input.run_id.as_deref(),
                input.workflow_id.as_deref(),
                input.after_run_id.as_deref(),
                input.after_sequence,
                fetch,
            )
            .map_err(|error| RuntimeError::before_effect(error.into()))?;
        let truncated = rows.len() > limit || (limit == 256 && rows.len() == 256);
        let activity = rows
            .iter()
            .take(limit)
            .map(activity_entry)
            .collect::<Result<Vec<_>>>()
            .map_err(RuntimeError::before_effect)?;
        let next_run_id = if truncated && input.run_id.is_none() {
            activity.last().map(|entry| entry.run_id.clone())
        } else {
            None
        };
        let next_sequence = if truncated {
            activity.last().map(|entry| entry.sequence)
        } else {
            None
        };
        let result = WorkflowActivityPage {
            outcome: WorkflowMethodOutcome::Available,
            activity,
            next_run_id,
            next_sequence,
            truncated,
            reason: None,
        };
        Ok(super::outcome(
            serde_json::to_value(result)?,
            BackendStateUpdate::Unchanged,
            super::private_scope(ctx),
        ))
    }

    async fn get_activity(
        &self,
        ctx: &BackendContext<'_>,
        input: WorkflowActivityPointInput,
    ) -> Result<BackendOutcome, RuntimeError> {
        if input.run_id.is_empty()
            || input.run_id.contains(':')
            || input.run_id.len() > 256
            || input.sequence == 0
        {
            return Err(RuntimeError::before_effect(anyhow::anyhow!(
                "invalid workflow activity locator"
            )));
        }
        let scope = orchestration_scope(ctx.caller);
        let store = cozo(ctx.runtime).map_err(RuntimeError::before_effect)?;
        if let Some(run) =
            sync_run_from_core(&store, ctx.runtime.core(), &scope, &input.run_id)
                .map_err(RuntimeError::before_effect)?
        {
            ensure_activity_rebuilt(&store, &scope, &run)
                .map_err(RuntimeError::before_effect)?;
        }
        let rows = store
            .list_workflow_activity(
                &scope,
                Some(&input.run_id),
                None,
                None,
                Some(input.sequence.saturating_sub(1)),
                1,
            )
            .map_err(|error| RuntimeError::before_effect(error.into()))?;
        let entry = rows
            .first()
            .filter(|row| row.sequence == input.sequence)
            .map(activity_entry)
            .transpose()
            .map_err(RuntimeError::before_effect)?;
        let result = match entry {
            Some(entry) => WorkflowActivityOutput {
                outcome: WorkflowMethodOutcome::Available,
                entry: Some(entry),
                reason: None,
            },
            None => WorkflowActivityOutput {
                outcome: WorkflowMethodOutcome::NotFound,
                entry: None,
                reason: Some("workflow activity sequence does not exist".into()),
            },
        };
        Ok(super::outcome(
            serde_json::to_value(result)?,
            BackendStateUpdate::Unchanged,
            super::private_scope(ctx),
        ))
    }

    // ── Graph run execution ────────────────────────────────────────────────

    async fn execute_run(&self, runtime: &Runtime, execution: &Arc<RunExecution>) -> Result<()> {
        // Only a unique, deterministic successor may continue locally.
        // Multiple choices yield the durable ready set to the lead's step.
        loop {
            let dispatch = {
                let mut run = execution.run.lock().await;
                ensure!(execution.available.load(Ordering::Acquire), "workflow owner unavailable");
                if run.status != og::WorkflowRunStatus::Queued {
                    return Ok(());
                }
                if self.inner.shutting_down.load(Ordering::Acquire) {
                    let mut candidate = run.clone();
                    candidate.status = og::WorkflowRunStatus::Paused;
                    candidate.reason = Some("workflow controller shutdown; explicit continuation required".into());
                    commit_transition(runtime, &execution.operation, &mut candidate, None)?;
                    *run = candidate;
                    return Ok(());
                }
                let [node_id] = run.ready_nodes.as_slice() else {
                    bail!("queued workflow requires exactly one ready node");
                };
                let node = run.spec.workflow.nodes.iter()
                    .find(|node| &node.node_id == node_id)
                    .cloned().context("ready node disappeared")?;
                if let Err(error) = require_live_graph(runtime, &execution.caller, &run) {
                    let mut candidate = run.clone();
                    candidate.status = og::WorkflowRunStatus::Interrupted;
                    candidate.reason = Some(bounded(&error.to_string(), 512));
                    commit_transition(runtime, &execution.operation, &mut candidate, None)?;
                    *run = candidate;
                    return Ok(());
                }
                if let Some(pending) = pending_gate(&run, &node)? {
                    park_at_gate(runtime, &execution.operation, &mut run, pending)?;
                    return Ok(());
                }
                lease_node(runtime, &execution.operation, &mut run, &node, &self.inner.epoch)?
            };
            self.execute_single_node(runtime, execution, &dispatch).await?;
        }
    }

    async fn execute_single_node(
        &self,
        runtime: &Runtime,
        execution: &Arc<RunExecution>,
        dispatch: &SingleNodeDispatch,
    ) -> Result<()> {
        let cozo_scope = orchestration_scope(&execution.caller);
        let (node, run_id, workflow_id, root_id, task_id, args, lead_label) = {
            let run = execution.run.lock().await;
            let node = run
                .spec
                .workflow
                .nodes
                .iter()
                .find(|node| node.node_id == dispatch.node_id)
                .cloned()
                .context("single node disappeared")?;
            let task = run.tasks.iter().find(|task| task.node_id == dispatch.node_id)
                .context("single node task disappeared")?;
            let attempt = task.attempts.last().context("node lease missing")?;
            ensure!(attempt.attempt_id == dispatch.attempt_id
                && attempt.lease.owner_epoch == self.inner.epoch
                && attempt.status == og::TaskStatus::Running
                && attempt.receipt.is_none(), "node lease changed");
            let mut args = resolved_arguments(&run, &node)?;
            let lead = match &node.binding {
                og::ObjectBinding::AgentRecord { agent_id, definition_version, .. } => {
                    let link = WorkflowNodeLink {
                        run_id: run.run_id.clone(),
                        task_id: task.task_id.clone(),
                        attempt_id: dispatch.attempt_id.clone(),
                        root_id: run.spec.root_id.clone(),
                        definition_version: *definition_version,
                    };
                    args["workflow_node"] = serde_json::to_value(link)?;
                    args["agent_id"] = json!(agent_id);
                    Some(agent_id.clone())
                }
                _ => origin_lookup(&run.spec.lead_agent),
            };
            (
                node,
                run.run_id.clone(),
                run.pins.workflow_id.clone(),
                if run.spec.root_id.is_empty() {
                    run.run_id.clone()
                } else {
                    run.spec.root_id.clone()
                },
                task.task_id.clone(),
                args,
                lead,
            )
        };
        let binding = node.binding.clone();
        if let og::ObjectBinding::ReadProperty {
            property,
            read_capability,
        } = binding.clone()
        {
            let denied = match runtime.require_capability(&execution.caller, &read_capability).await {
                Err(error) => Some(bounded(error.message(), 512)),
                Ok(()) if !runtime.can_read_plugin(&execution.caller, &node.plugin_id).await? =>
                    Some("committed property read is not authorized".into()),
                Ok(()) => None,
            };
            let snapshot = if denied.is_none() {
                let scope = state_scope(&execution.caller);
                Some(
                    runtime
                        .core()
                        .committed_snapshot(&scope, &node.plugin_id, &node.object_path)?,
                )
            } else {
                None
            };
            let mut run = execution.run.lock().await;
            ensure!(
                execution.available.load(Ordering::Acquire),
                "workflow run ownership lost before read"
            );
            let mut candidate = run.clone();
            let finished = now_rfc3339();
            let mut observation_revision = None;
            let mut read_result = None;
            let (task_status, task_reason) = {
                let task = candidate
                    .tasks
                    .iter_mut()
                    .find(|task| task.task_id == task_id)
                    .context("task disappeared")?;
                let attempt = task
                    .attempts
                    .iter_mut()
                    .find(|attempt| attempt.attempt_id == dispatch.attempt_id)
                    .context("attempt disappeared")?;
                if let Some(reason) = denied {
                    task.status = og::TaskStatus::Denied;
                    task.reason = Some(reason.clone());
                    attempt.status = og::TaskStatus::Denied;
                    attempt.reason = Some(reason);
                } else {
                    match snapshot {
                        Some(Some(snapshot)) => {
                            observation_revision = Some(snapshot.event_id);
                            let value = snapshot
                                .state
                                .get(property.as_str())
                                .cloned()
                                .unwrap_or(Value::Null);
                            if let Err(error) = og::validate_node_output(&node, &value) {
                                task.status = og::TaskStatus::NeedsReview;
                                task.reason = Some(error.to_string());
                                attempt.status = og::TaskStatus::NeedsReview;
                                attempt.reason = Some(error.to_string());
                            } else {
                                task.status = og::TaskStatus::Succeeded;
                                task.result = Some(value.clone());
                                task.reason =
                                    Some(format!("observation_revision:{}", snapshot.event_id));
                                attempt.status = og::TaskStatus::Succeeded;
                                read_result = Some(value);
                            }
                        }
                        _ => {
                            task.status = og::TaskStatus::FailedBeforeEffect;
                            task.reason =
                                Some("canonical committed object is unavailable".into());
                            attempt.status = og::TaskStatus::FailedBeforeEffect;
                            attempt.reason = task.reason.clone();
                        }
                    }
                }
                attempt.finished_at = Some(finished.clone());
                (task.status, task.reason.clone())
            };
            if let Some(value) = read_result {
                candidate.results.insert(dispatch.node_id.clone(), value);
            }
            advance_run(&mut candidate);
            let status_text = enum_text(&candidate.status)?;
            commit_transition(runtime, &execution.operation, &mut candidate, None)?;
            *run = candidate;
            let detail = WorkflowActivityDetail {
                attempt_id: Some(dispatch.attempt_id.clone()),
                task_status: Some(enum_text(&task_status).unwrap_or_else(|_| "unknown".into())),
                observation_revision,
                reason: task_reason,
                outcome: Some(status_text.clone()),
                ..WorkflowActivityDetail::default()
            };
            append_activity_logged(
                runtime,
                &cozo_scope,
                &workflow_id,
                &run_id,
                Some(&task_id),
                Some(&dispatch.node_id),
                "node.outcome",
                &status_text,
                None,
                None,
                &detail,
            );
            return Ok(());
        }
        let (og::ObjectBinding::Operation { method, .. }
        | og::ObjectBinding::AgentRecord { method, .. }) = binding
        else {
            bail!("unsupported workflow node binding");
        };
        let operation_id = dispatch
            .operation_id
            .context("single node operation id missing")?;
        let op_text = operation_id.to_string();
        {
            let detail = WorkflowActivityDetail {
                attempt_id: Some(dispatch.attempt_id.clone()),
                task_status: Some("running".into()),
                outcome: Some("dispatched".into()),
                ..WorkflowActivityDetail::default()
            };
            append_activity_logged(
                runtime,
                &cozo_scope,
                &workflow_id,
                &run_id,
                Some(&task_id),
                Some(&dispatch.node_id),
                "node.dispatch",
                "dispatched",
                Some(&op_text),
                None,
                &detail,
            );
        }
        let attribution = attribution_for(
            &execution.caller,
            "workflow-object-graph",
            &run_id,
            &task_id,
            &dispatch.attempt_id,
            &root_id,
            lead_label,
        );
        let call = workflow_checkpoint(
            &execution.caller,
            &node.plugin_id,
            &method,
            &args,
            attribution,
        )?;
        let outcome = tokio::time::timeout(
            Duration::from_secs(STEP_TIMEOUT_SECS),
            runtime.invoke_fuse_with_checkpoint(
                &execution.caller,
                &node.plugin_id,
                &method,
                args,
                operation_id,
                call,
            ),
        )
        .await;
        let mut run = execution.run.lock().await;
        ensure!(
            execution.available.load(Ordering::Acquire),
            "workflow run ownership lost while a node was in flight"
        );
        let mut candidate = run.clone();
        let task = candidate
            .tasks
            .iter_mut()
            .find(|task| task.task_id == task_id)
            .context("task disappeared")?;
        let attempt = task
            .attempts
            .iter_mut()
            .find(|attempt| attempt.attempt_id == dispatch.attempt_id)
            .context("attempt disappeared")?;
        let finished = now_rfc3339();
        let (task_status, reason, receipt, result_value) = match outcome {
            Ok(Ok(runtime_result)) => {
                let receipt = receipt_ref(&node.plugin_id, &method, &runtime_result);
                let result = runtime_result.result;
                if let og::ObjectBinding::AgentRecord { agent_id, .. } = &node.binding {
                    match serde_json::from_value::<RunSummary>(result) {
                        Ok(summary) if !summary.workstack_id.is_empty()
                            && summary.revision > 0 && summary.root_id == root_id
                            && summary.lead_agent_id.as_ref() == Some(agent_id)
                            && summary.requestor_principal_id == execution.caller.principal_id
                            && summary.requestor_session_id == execution.caller.session_id =>
                        {
                            task.child_workstack = Some(og::ChildWorkstackRef {
                                workstack_id: summary.workstack_id,
                                revision: summary.revision,
                                owner_operation_id: receipt.operation_id.clone(),
                            });
                            (og::TaskStatus::NeedsReview, Some("waiting for agent child".into()), Some(receipt), None)
                        }
                        _ => (og::TaskStatus::NeedsReview,
                            Some("agent submission has no matching child proof".into()), Some(receipt), None),
                    }
                } else if let Err(error) = og::validate_node_output(&node, &result) {
                    (og::TaskStatus::NeedsReview,
                        Some(format!("method completed but output contract violated: {error}")),
                        Some(receipt), None)
                } else {
                    match method_domain_success(&result) {
                        Ok(true) => (og::TaskStatus::Succeeded, None, Some(receipt), Some(result)),
                        Ok(false) => (og::TaskStatus::DomainFailed,
                            Some("method completed with domain failure; effects are not undone".into()),
                            Some(receipt), Some(result)),
                        Err(error) => (og::TaskStatus::NeedsReview, Some(error), Some(receipt), None),
                    }
                }
            }
            Ok(Err(error)) => {
                let status = if error.outcome_unknown() {
                    og::TaskStatus::OutcomeUnknown
                } else if error.is_denied() {
                    og::TaskStatus::Denied
                } else if error.is_review() {
                    og::TaskStatus::NeedsReview
                } else {
                    og::TaskStatus::FailedBeforeEffect
                };
                (status, Some(bounded(error.message(), 512)), None, None)
            }
            Err(_) => (
                og::TaskStatus::OutcomeUnknown,
                Some(
                    "node deadline exceeded; operation retained for reconciliation, no retry"
                        .into(),
                ),
                None,
                None,
            ),
        };
        let receipt_for_activity = receipt.clone();
        let reason_for_activity = reason.clone();
        // A successful submission is not evidence that the agent finished.
        let awaiting_child = task.child_workstack.is_some();
        attempt.status = if awaiting_child { og::TaskStatus::Succeeded } else { task_status };
        attempt.finished_at = Some(finished);
        attempt.receipt = receipt;
        attempt.reason = if awaiting_child { None } else { reason.clone() };
        task.status = task_status;
        task.reason = reason;
        if let Some(value) = result_value {
            candidate.results.insert(dispatch.node_id.clone(), value.clone());
            task.result = Some(value);
        }
        advance_run(&mut candidate);
        let status_text = enum_text(&candidate.status)?;
        let task_status_text = enum_text(&task_status)?;
        commit_transition(runtime, &execution.operation, &mut candidate, None)?;
        *run = candidate;
        if let Some(receipt) = &receipt_for_activity {
            let detail = WorkflowActivityDetail {
                attempt_id: Some(dispatch.attempt_id.clone()),
                task_status: Some(task_status_text.clone()),
                outcome: Some("receipt_completed".into()),
                reason: reason_for_activity.clone(),
                ..WorkflowActivityDetail::default()
            };
            append_activity_logged(
                runtime,
                &cozo_scope,
                &workflow_id,
                &run_id,
                Some(&task_id),
                Some(&dispatch.node_id),
                "node.receipt",
                "receipt_completed",
                Some(&op_text),
                Some(receipt),
                &detail,
            );
        }
        let detail = WorkflowActivityDetail {
            attempt_id: Some(dispatch.attempt_id.clone()),
            task_status: Some(task_status_text.clone()),
            outcome: Some(status_text.clone()),
            reason: reason_for_activity.clone(),
            ..WorkflowActivityDetail::default()
        };
        append_activity_logged(
            runtime,
            &cozo_scope,
            &workflow_id,
            &run_id,
            Some(&task_id),
            Some(&dispatch.node_id),
            "node.outcome",
            &status_text,
            Some(&op_text),
            receipt_for_activity.as_ref(),
            &detail,
        );
        if !awaiting_child && task_status != og::TaskStatus::Succeeded {
            if let Some(reason) = &reason_for_activity {
                let detail = WorkflowActivityDetail {
                    attempt_id: Some(dispatch.attempt_id.clone()),
                    task_status: Some(task_status_text.clone()),
                    outcome: Some(status_text.clone()),
                    reason: Some(reason.clone()),
                    ..WorkflowActivityDetail::default()
                };
                append_activity_logged(
                    runtime,
                    &cozo_scope,
                    &workflow_id,
                    &run_id,
                    Some(&task_id),
                    Some(&dispatch.node_id),
                    "node.error",
                    &status_text,
                    Some(&op_text),
                    receipt_for_activity.as_ref(),
                    &detail,
                );
            }
        }
        Ok(())
    }
}

fn resolved_arguments(run: &og::WorkflowRun, node: &og::ObjectNode) -> Result<Value> {
    if let Some(og::CheckpointRequirement::Input { input_port, .. }) = &node.checkpoint {
        let value = run.checkpoint_inputs.get(&node.node_id).context("checkpoint input unavailable")?;
        let mut resolved = node.clone();
        resolved.arguments.insert(input_port.clone(), value.clone());
        return Ok(og::resolve_arguments(&run.spec.workflow, &resolved, &run.results)?);
    }
    Ok(og::resolve_arguments(&run.spec.workflow, node, &run.results)?)
}

/// A gate and its run are one revision-fenced core append. Mirroring or
/// notification failure cannot expose half a decision or authorize a retry.
fn commit_transition(
    runtime: &Runtime,
    operation: &MethodOperation,
    run: &mut og::WorkflowRun,
    checkpoint: Option<&og::PendingCheckpoint>,
) -> Result<()> {
    let previous = run.revision;
    run.revision = previous.checked_add(1).context("workflow revision overflow")?;
    run.updated_at = now_rfc3339();
    run.ready_nodes = compute_ready_nodes(run);
    let key = format!("run:{}", run.run_id);
    let core = runtime.core();
    let writer = core.orchestration_writer(operation, DOMAIN, &key)?;
    let value = serde_json::to_value(&*run)?;
    ensure!(serde_json::to_vec(&value)?.len() <= MAX_RUN_RECORD_BYTES, "workflow record exceeds capacity");
    let scope = OrchestrationScope {
        principal_id: run.spec.requestor.principal_id.clone(),
        session_id: run.spec.requestor.session_id.clone(),
        session_genesis: run.spec.requestor.session_genesis.clone(),
    };
    if let Some(gate) = checkpoint {
        core.orchestration_cas_records(&writer, vec![
            OrchestrationRecordUpdate { key, expected_revision: Some(previous), value },
            OrchestrationRecordUpdate {
                key: format!("checkpoint:{}", gate.checkpoint_id),
                expected_revision: (gate.revision > 1).then_some(gate.revision - 1),
                value: serde_json::to_value(gate)?,
            },
        ])?;
        if let Err(error) = cozo(runtime).and_then(|store| {
            mirror_checkpoint(&store, &scope, &run.pins.workflow_id, gate, &run.updated_at)
        }) {
            tracing::warn!(run_id = %run.run_id, %error, "checkpoint mirror unavailable");
        }
    } else {
        core.orchestration_cas(&writer, Some(previous), value)?;
    }
    mirror_run_logged(runtime, &scope, run);
    let kind = match checkpoint.map(|gate| gate.status) {
        Some(og::CheckpointStatus::Pending) => "checkpoint.pending",
        Some(og::CheckpointStatus::Consumed) => "checkpoint.consumed",
        Some(og::CheckpointStatus::Cancelled) => "checkpoint.cancelled",
        None if run.status.terminal() => "run.finalized",
        None => "run.transition",
    };
    let status = enum_text(&run.status)?;
    let detail = WorkflowActivityDetail {
        reason: run.reason.clone(),
        outcome: Some(status.clone()),
        checkpoint_id: checkpoint.map(|gate| gate.checkpoint_id.clone()),
        ..WorkflowActivityDetail::default()
    };
    append_activity_logged(runtime, &scope, &run.pins.workflow_id, &run.run_id,
        checkpoint.map(|gate| gate.task_id.as_str()), checkpoint.map(|gate| gate.node_id.as_str()),
        kind, &status, None, None, &detail);
    Ok(())
}

fn gate_arguments_hash(run: &og::WorkflowRun, node: &og::ObjectNode) -> Result<String> {
    let args = og::resolve_inputs(&run.spec.workflow, node, &run.results)?;
    Ok(og::pending_hash(&serde_json::to_value(args)?)?)
}

fn pending_gate(run: &og::WorkflowRun, node: &og::ObjectNode) -> Result<Option<og::PendingCheckpoint>> {
    let Some(requirement) = &node.checkpoint else { return Ok(None) };
    let task = run.tasks.iter().find(|task| task.node_id == node.node_id).context("missing checkpoint task")?;
    if task.checkpoint_id.is_some() {
        ensure!(task.status == og::TaskStatus::Ready, "checkpoint has not been consumed");
        return Ok(None);
    }
    let (kind, response_schema, approver, preview) = match requirement {
        og::CheckpointRequirement::Approval { approver_capability, preview } =>
            (og::CheckpointKind::Approval, None, approver_capability, preview),
        og::CheckpointRequirement::Input { approver_capability, preview, response_schema, .. } =>
            (og::CheckpointKind::Input, Some(response_schema.clone()), approver_capability, preview),
    };
    Ok(Some(og::PendingCheckpoint {
        checkpoint_id: Uuid::new_v4().to_string(),
        domain: DOMAIN.into(),
        run_id: run.run_id.clone(),
        task_id: task.task_id.clone(),
        node_id: node.node_id.clone(),
        revision: 1,
        kind,
        response_schema,
        pending_plan_hash: og::pending_hash(&json!(&run.pins.content_digest))?,
        arguments_hash: gate_arguments_hash(run, node)?,
        requester_scope: run.spec.requestor.clone(),
        executor_delegation_ref: None,
        approver_capability: approver.clone(),
        prior_receipts: run.tasks.iter().flat_map(|task| &task.attempts)
            .filter_map(|attempt| attempt.receipt.clone()).collect(),
        preview: preview.clone(),
        status: og::CheckpointStatus::Pending,
        created_at: now_rfc3339(),
        consumed_at: None,
        consumed_decision: None,
    }))
}

fn park_at_gate(
    runtime: &Runtime,
    operation: &MethodOperation,
    run: &mut og::WorkflowRun,
    gate: og::PendingCheckpoint,
) -> Result<()> {
    let mut candidate = run.clone();
    let task = candidate.tasks.iter_mut().find(|task| task.task_id == gate.task_id)
        .context("checkpoint task disappeared")?;
    task.status = og::TaskStatus::NeedsReview;
    task.checkpoint_id = Some(gate.checkpoint_id.clone());
    task.reason = Some(format!("pending checkpoint {}", gate.checkpoint_id));
    candidate.status = og::WorkflowRunStatus::NeedsReview;
    candidate.reason = task.reason.clone();
    commit_transition(runtime, operation, &mut candidate, Some(&gate))?;
    *run = candidate;
    Ok(())
}

fn lease_node(
    runtime: &Runtime,
    operation: &MethodOperation,
    run: &mut og::WorkflowRun,
    node: &og::ObjectNode,
    epoch: &str,
) -> Result<SingleNodeDispatch> {
    let dispatch = SingleNodeDispatch {
        node_id: node.node_id.clone(),
        attempt_id: Uuid::new_v4().to_string(),
        operation_id: (!matches!(node.binding, og::ObjectBinding::ReadProperty { .. })).then(Uuid::new_v4),
    };
    let mut candidate = run.clone();
    let task = candidate.tasks.iter_mut().find(|task| task.node_id == node.node_id)
        .context("ready task disappeared")?;
    ensure!(task.attempts.is_empty() && matches!(task.status,
        og::TaskStatus::PendingDependencies | og::TaskStatus::Ready), "node already dispatched");
    let now = chrono::Utc::now();
    let lease = og::Lease {
        owner_epoch: epoch.to_owned(),
        fence: run.revision.checked_add(1).context("lease fence exhausted")?,
        deadline: (now + chrono::Duration::seconds(STEP_TIMEOUT_SECS as i64))
            .to_rfc3339_opts(chrono::SecondsFormat::Nanos, true),
    };
    let task_id = task.task_id.clone();
    let op_id = dispatch.operation_id.map(|id| id.to_string());
    task.status = og::TaskStatus::Running;
    task.reason = None;
    task.attempts.push(og::TaskAttempt {
        attempt_id: dispatch.attempt_id.clone(),
        run_id: run.run_id.clone(),
        task_id: task_id.clone(),
        operation_id: op_id.clone(),
        lease: lease.clone(),
        status: og::TaskStatus::Running,
        started_at: now.to_rfc3339_opts(chrono::SecondsFormat::Nanos, true),
        finished_at: None,
        receipt: None,
        reason: None,
    });
    candidate.status = og::WorkflowRunStatus::Running;
    candidate.reason = None;
    candidate.owner_epoch = epoch.to_owned();
    commit_transition(runtime, operation, &mut candidate, None)?;
    *run = candidate;
    let scope = OrchestrationScope {
        principal_id: run.spec.requestor.principal_id.clone(),
        session_id: run.spec.requestor.session_id.clone(),
        session_genesis: run.spec.requestor.session_genesis.clone(),
    };
    let detail = WorkflowActivityDetail {
        attempt_id: Some(dispatch.attempt_id.clone()),
        lease_fence: Some(lease.fence),
        lease_deadline: Some(lease.deadline),
        task_status: Some("running".into()),
        outcome: Some("leased".into()),
        ..WorkflowActivityDetail::default()
    };
    append_activity_logged(runtime, &scope, &run.pins.workflow_id, &run.run_id,
        Some(&task_id), Some(&node.node_id), "node.lease", "leased", op_id.as_deref(), None, &detail);
    Ok(dispatch)
}

fn method_domain_success(result: &Value) -> std::result::Result<bool, String> {
    let exit = result.get("exit_code").map(|value| {
        value.as_i64().map(|code| code == 0).ok_or("invalid exit_code in method output")
    }).transpose()?;
    let success = result.get("success").map(|value| {
        value.as_bool().ok_or("invalid success flag in method output")
    }).transpose()?;
    if exit.zip(success).is_some_and(|(exit, success)| exit != success) {
        return Err("conflicting method outcome fields".into());
    }
    Ok(exit.or(success).unwrap_or(true))
}

fn receipt_ref(plugin: &str, method: &str, result: &RuntimeResult) -> og::ReceiptRef {
    og::ReceiptRef {
        operation_id: result.receipt.operation_id.clone(),
        plugin_id: plugin.to_owned(),
        method: method.to_owned(),
        event_id: result.receipt.event_id,
        event_hash: result.receipt.event_hash.clone(),
        terminal_event_id: Some(result.receipt.terminal_event_id),
        terminal_event_hash: Some(result.receipt.terminal_event_hash.clone()),
    }
}

/// None means dependencies are not resolved. A false predicate is a durable
/// skip, not a pending phase. Only a proven domain failure opens that branch.
fn phase_condition(run: &og::WorkflowRun, node: &og::ObjectNode) -> Option<bool> {
    let edges = run.spec.workflow.connections.iter().filter(|edge| edge.to_node == node.node_id);
    let mut all_succeeded = true;
    let mut domain_failed = false;
    let mut data_available = true;
    let mut any_executed = false;
    for (id, data) in node.after.iter().map(|id| (id, false))
        .chain(edges.map(|edge| (&edge.from_node, true)))
    {
        let task = run.tasks.iter().find(|task| task.node_id == *id)?;
        match task.status {
            og::TaskStatus::Succeeded => any_executed = true,
            og::TaskStatus::DomainFailed => {
                all_succeeded = false;
                any_executed = true;
                domain_failed = true;
            }
            og::TaskStatus::Skipped => {
                all_succeeded = false;
                data_available &= !data;
            }
            _ => return None,
        }
    }
    Some(data_available && match node.condition.unwrap_or(og::NodeCondition::AllSucceeded) {
        og::NodeCondition::AllSucceeded => all_succeeded,
        og::NodeCondition::AnyDomainFailed => domain_failed,
        og::NodeCondition::AnySettled => any_executed,
    })
}

fn compute_ready_nodes(run: &og::WorkflowRun) -> Vec<String> {
    if !matches!(run.status, og::WorkflowRunStatus::Queued | og::WorkflowRunStatus::NeedsReview)
        || run.tasks.iter().any(|task| matches!(task.status,
            og::TaskStatus::NeedsReview | og::TaskStatus::Running | og::TaskStatus::Leased
            | og::TaskStatus::OutcomeUnknown | og::TaskStatus::Interrupted
            | og::TaskStatus::Denied | og::TaskStatus::FailedBeforeEffect))
    {
        return Vec::new();
    }
    run.tasks.iter()
        .filter(|task| matches!(task.status, og::TaskStatus::Ready | og::TaskStatus::PendingDependencies)
            && task.attempts.is_empty())
        .filter_map(|task| {
            let node = run.spec.workflow.nodes.iter().find(|node| node.node_id == task.node_id)?;
            (phase_condition(run, node) == Some(true)).then(|| task.node_id.clone())
        }).collect()
}

fn advance_run(run: &mut og::WorkflowRun) {
    use og::{TaskStatus as T, WorkflowRunStatus as R};
    let has = |status| run.tasks.iter().any(|task| task.status == status);
    if has(T::OutcomeUnknown) {
        run.status = R::OutcomeUnknown;
        run.reason = Some("unresolved operation; no replay".into());
        return;
    }
    if run.status == R::CancelRequested {
        run.status = R::Cancelled;
        run.reason = Some("cancelled after dispatch; effects are not undone".into());
        return;
    }
    if has(T::Interrupted) || has(T::Denied) || has(T::FailedBeforeEffect) {
        run.status = R::Failed;
        run.reason = Some("workflow stopped without a usable domain outcome".into());
        return;
    }
    if has(T::NeedsReview) {
        run.status = R::NeedsReview;
        run.reason = run.tasks.iter().find(|task| task.status == T::NeedsReview)
            .and_then(|task| task.reason.clone());
        return;
    }
    // Tasks are persisted in validated topological order, so one pass also
    // settles every descendant of a branch that was not taken.
    for index in 0..run.tasks.len() {
        let task = &run.tasks[index];
        if !matches!(task.status, T::PendingDependencies | T::Ready) {
            continue;
        }
        let Some(node) = run.spec.workflow.nodes.iter().find(|node| node.node_id == task.node_id) else {
            run.status = R::NeedsReview;
            run.reason = Some("workflow task missing its pinned node".into());
            return;
        };
        if phase_condition(run, node) == Some(false) {
            run.tasks[index].status = T::Skipped;
            run.tasks[index].reason = Some("typed branch not selected".into());
        }
    }
    if run.tasks.iter().all(|task| task.status.settled()) {
        let failed = run.tasks.iter().any(|task| task.status == T::DomainFailed);
        run.status = if failed { R::Failed } else { R::Succeeded };
        run.reason = failed.then(|| "a method returned a domain failure".into());
    } else if run.status == R::PauseRequested {
        run.status = R::Paused;
        run.reason = None;
    } else {
        run.status = R::Queued;
        let ready = compute_ready_nodes(run);
        if run.spec.lead_selection_required || ready.len() != 1 {
            run.spec.lead_selection_required = true;
            run.status = R::NeedsReview;
            run.reason = Some("ready nodes await lead selection".into());
        } else {
            run.reason = None;
        }
    }
}

#[cfg(test)]
mod child_outcome_tests {
    use super::*;

    const CHILD: &str = "workstack:56773406-3709-4cfd-a9b2-79737c8a05a1";
    const EFFECT: &str = "842d542a-81bb-453b-8021-fee197a81aa3";

    fn catalog_receipt(binding: &CatalogAgentMethod, result: Value) -> MethodExecutionReceipt {
        MethodExecutionReceipt {
            origin: None, success: true, outcome: "completed".into(),
            operation_id: "aa64fc52-5b13-46a9-9b94-e903985f81ec".into(),
            plugin_id: "cognitive".into(), method: binding.declaration.name.clone(),
            event_id: 1, terminal_event_id: 2, event_hash: "a".repeat(64),
            terminal_event_hash: "b".repeat(64), result,
        }
    }

    #[test]
    fn retained_catalog_step_waits_for_exact_child_and_counts_only_proven_completion() {
        let target = cognitive_agents::catalog_agent_method("code-review-orchestrator", "run_workflow").unwrap();
        let mut receipt = catalog_receipt(target, json!({
            "agent_type":target.agent_type, "operation":target.operation, "workstack_id":CHILD,
            "lifecycle":"working","outcome":"available","evidence":[],"receipt_refs":[],"specialist":null
        }));
        let op = Uuid::parse_str(&receipt.operation_id).unwrap();
        let classify = |r: &MethodExecutionReceipt| child_verdict(target, op, r, &r.result);
        let mut doc = json!({"completed_steps":0,"actions":[]});
        for status in ["running", "paused"] {
            let verdict = classify(&receipt);
            assert_eq!(verdict.apply(&mut doc, status, receipt.method.clone(), 20).unwrap(), "paused");
            assert_eq!(doc["pending_child"]["workstack_id"], CHILD);
            assert_eq!(doc["completed_steps"], 0);
            assert_eq!(doc["actions"], json!([]));
        }
        receipt.result["lifecycle"] = json!("satisfied");
        receipt.result["evidence"] = json!([{
            "kind":"workflows.run_workflow","reference":EFFECT,"satisfied":true,"digest":"a".repeat(64)
        }]);
        assert_eq!(classify(&receipt), ChildVerdict::Unknown(Some(CHILD.into())));
        receipt.result["evidence"].as_array_mut().unwrap().push(json!({
            "kind":"workflow_terminal","reference":format!("run:{EFFECT}"),"satisfied":true,"digest":"b".repeat(64)
        }));
        let pending = PendingChild::deserialize(&doc["pending_child"]).unwrap();
        let observed = CatalogRequestOutput::deserialize(&receipt.result).unwrap();
        let verdict = catalog_verdict(target, observed);
        assert_eq!(verdict.apply(&mut doc, "paused", pending.method, pending.duration_ms).unwrap(), "queued");
        assert!(doc["pending_child"].is_null() && doc["reason"].is_null());
        assert_eq!(doc["completed_steps"], 1);
        assert_eq!(doc["actions"][0]["ok"], true);
        assert!(!doc.to_string().contains(EFFECT));
    }

    #[test]
    fn retained_execution_rejects_misbound_malformed_or_contradictory_receipts() {
        let target = cognitive_agents::catalog_agent_method("rust-executor", "check").unwrap();
        let mut receipt = catalog_receipt(target, json!({
            "agent_type":target.agent_type,"operation":target.operation,"workstack_id":CHILD,
            "lifecycle":"satisfied","outcome":"available","receipt_refs":[EFFECT],"specialist":null,
            "evidence":[{"kind":"identity_sled.execute_in_owned_container","reference":EFFECT,
                "digest":"a".repeat(64),"satisfied":true}]
        }));
        let op = Uuid::parse_str(&receipt.operation_id).unwrap();
        let classify = |r: &MethodExecutionReceipt| child_verdict(target, op, r, &r.result);
        assert_eq!(classify(&receipt), ChildVerdict::Succeeded(Some(CHILD.into())));
        assert_eq!(child_verdict(target, Uuid::nil(), &receipt, &receipt.result), ChildVerdict::Unknown(None));
        assert_eq!(child_verdict(target, op, &receipt, &json!({"success":true})), ChildVerdict::Unknown(None));
        receipt.terminal_event_id = receipt.event_id;
        assert_eq!(classify(&receipt), ChildVerdict::Unknown(None));
        receipt.terminal_event_id = 2;
        receipt.result["operation"] = json!("build");
        assert_eq!(classify(&receipt), ChildVerdict::Unknown(None));
        receipt.result["operation"] = json!("check");
        receipt.result["evidence"][0]["digest"] = json!("bad");
        assert_eq!(classify(&receipt), ChildVerdict::Unknown(Some(CHILD.into())));
        receipt.result["evidence"][0]["digest"] = json!("a".repeat(64));
        receipt.result["evidence"].as_array_mut().unwrap().push(json!({
            "kind":"owned_container_exit_nonzero","reference":EFFECT,"satisfied":false,"digest":"a".repeat(64)
        }));
        assert_eq!(classify(&receipt), ChildVerdict::Unknown(Some(CHILD.into())));
        for (state, status) in [("failed", "failed"), ("outcome_unknown", "outcome_unknown")] {
            receipt.result["lifecycle"] = json!(state);
            let mut doc = json!({"completed_steps":0,"actions":[]});
            assert_eq!(classify(&receipt).apply(&mut doc, "running", receipt.method.clone(), 1).unwrap(), status);
            assert_eq!(doc["completed_steps"], 0);
            assert_eq!(doc["actions"][0]["ok"], false);
            assert!(doc["reason"].as_str().unwrap().contains(CHILD));
        }
    }

    #[test]
    fn red_phase_requires_one_correlated_nonzero_receipt_not_just_any_failure() {
        let method = op_agents::agent::EvidenceRef {
            kind: "identity_sled.execute_in_owned_container".into(),
            reference: "operation:test".into(), digest: Some("a".repeat(64)), satisfied: false,
        };
        let mut rows = vec![method.clone()];
        assert!(!proven_nonzero_exit(&rows));
        let mut domain = method.clone();
        domain.kind = "owned_container_exit_nonzero".into();
        domain.reference = "operation:other".into();
        rows.push(domain);
        assert!(!proven_nonzero_exit(&rows));
        rows[1].reference = method.reference.clone();
        rows[1].digest = Some("b".repeat(64));
        assert!(!proven_nonzero_exit(&rows));
        rows[1].digest = method.digest.clone();
        assert!(proven_nonzero_exit(&rows));
        rows.push(op_agents::agent::EvidenceRef { satisfied: true, ..method });
        assert!(!proven_nonzero_exit(&rows));
    }

    #[test]
    fn unknown_child_blocks_reexecution_and_the_domain_failure_branch() {
        let node = |id: &str| json!({
            "node_id":id, "plugin_id":"agents", "object_path":"/agents/builder",
            "schema_hash":"a".repeat(64), "schema_version":"1", "policy_revision":1,
            "binding":{"kind":"agent_record","agent_id":"builder","definition_version":1,
                "method":"submit_request","required_capability":"agents.submit"},
            "input_ports":[], "output_ports":[], "arguments":{}
        });
        let mut branch = node("recover");
        branch["after"] = json!(["test"]);
        branch["condition"] = json!("any_domain_failed");
        let lead = json!({"kind":"explicit","agent_id":"builder"});
        let pins = json!({"workflow_id":"test-suite","workflow_version":1,"content_digest":"b".repeat(64),
            "catalog_revision":"v1","policy_revision":1});
        let mut run: og::WorkflowRun = serde_json::from_value(json!({
            "run_id":"run:suite", "revision":1, "status":"queued", "owner_epoch":"one",
            "updated_at":"2026-01-01T00:00:00Z", "results":{}, "pins":pins,
            "spec":{"run_id":"run:suite","lead_agent":lead,"accepted_at":"2026-01-01T00:00:00Z",
                "budget_max_tasks":2, "requestor":{"principal_id":"owner","session_id":"request","session_genesis":"genesis"},
                "workflow":{"workflow_id":"test-suite","version":1,"content_digest":pins["content_digest"],
                    "lead_agent":lead,"component":"","catalog_revision":"v1","policy_revision":1,
                    "topological_order":["test","recover"],"nodes":[node("test"),branch],"connections":[]}},
            "tasks":[
                {"task_id":"task:test","node_id":"test","status":"outcome_unknown",
                 "child_workstack":{"workstack_id":"workstack:test","revision":2,"owner_operation_id":"op:submit"},
                 "attempts":[{"attempt_id":"attempt:1","run_id":"run:suite","task_id":"task:test",
                     "operation_id":"op:submit","status":"outcome_unknown","started_at":"2026-01-01T00:00:00Z",
                     "lease":{"owner_epoch":"one","fence":1,"deadline":"2026-01-01T00:01:00Z"}}]},
                {"task_id":"task:recover","node_id":"recover","status":"pending_dependencies","attempts":[]}]
        })).unwrap();
        assert!(compute_ready_nodes(&run).is_empty());
        assert_eq!(phase_condition(&run, &run.spec.workflow.nodes[1]), None);
        advance_run(&mut run);
        assert_eq!(run.status, og::WorkflowRunStatus::OutcomeUnknown);
        assert!(compute_ready_nodes(&run).is_empty());
        run.tasks[0].status = og::TaskStatus::DomainFailed;
        run.status = og::WorkflowRunStatus::Queued;
        assert_eq!(compute_ready_nodes(&run), ["recover"]);
    }
}

fn run_summary(
    run: &og::WorkflowRun,
    pending_checkpoints: u32,
    owned: bool,
) -> WorkflowRunSummaryOutput {
    // NeedsReview/Paused and pending checkpoint gates are durable, ownerless
    // continuation states: they are truthful states, not lost-owner interrupts.
    let durable_ownerless_state = matches!(
        run.status,
        og::WorkflowRunStatus::NeedsReview | og::WorkflowRunStatus::Paused
    ) || pending_checkpoints > 0;
    let interrupted =
        !owned && !run.status.terminal() && !durable_ownerless_state;
    let status = if interrupted {
        og::WorkflowRunStatus::Interrupted
    } else {
        run.status
    };
    let reason = if interrupted {
        Some("run owner unavailable; retained phase may have caused effects; never auto-replayed".into())
    } else {
        run.reason.clone()
    };
    WorkflowRunSummaryOutput {
        run_id: run.run_id.clone(),
        workflow_id: run.pins.workflow_id.clone(),
        workflow_version: run.pins.workflow_version,
        content_digest: run.pins.content_digest.clone(),
        status,
        revision: run.revision,
        accepted_at: run.spec.accepted_at.clone(),
        root_id: if run.spec.root_id.is_empty() {
            run.run_id.clone()
        } else {
            run.spec.root_id.clone()
        },
        parent_run_id: run.spec.parent_run_id.clone(),
        workstack_id: run.spec.workstack_id.clone(),
        reservation_id: run.spec.reservation_id.clone(),
        budget_max_tasks: run.spec.budget_max_tasks,
        budget_deadline: run.spec.budget_deadline.clone(),
        lead_agent: run.spec.lead_agent.clone(),
        catalog_revision: run.pins.catalog_revision.clone(),
        policy_revision: run.pins.policy_revision,
        tasks: run.tasks.clone(),
        reason,
        pending_checkpoints,
        ready_nodes: ready_node_details(run),
    }
}

fn ready_node_details(run: &og::WorkflowRun) -> Vec<ReadyWorkflowNode> {
    let ready = compute_ready_nodes(run);
    ready
        .into_iter()
        .filter_map(|node_id| {
            let node = run
                .spec
                .workflow
                .nodes
                .iter()
                .find(|node| node.node_id == node_id)?
                .clone();
            let input_ports = node
                .input_ports
                .iter()
                .map(|port| {
                    let connection = run.spec.workflow.connections.iter().find(|connection| {
                        connection.to_node == node.node_id && connection.to_port == port.name
                    });
                    let checkpoint_bound = run.checkpoint_inputs.contains_key(&node.node_id)
                        && matches!(
                            &node.checkpoint,
                            Some(og::CheckpointRequirement::Input { input_port, .. })
                                if input_port == &port.name
                        );
                    let argument_bound = node.arguments.contains_key(&port.name);
                    let source = if argument_bound {
                        Some("argument".to_string())
                    } else if let Some(connection) = connection {
                        Some(format!(
                            "connection:{}:{}",
                            connection.from_node, connection.from_port
                        ))
                    } else if checkpoint_bound {
                        Some("checkpoint".to_string())
                    } else if port.default.is_some() {
                        Some("default".to_string())
                    } else {
                        None
                    };
                    let bound = argument_bound
                        || connection.is_some()
                        || checkpoint_bound
                        || port.default.is_some();
                    ReadyPortStatus {
                        name: port.name.clone(),
                        required: port.required,
                        bound,
                        source,
                    }
                })
                .collect();
            Some(ReadyWorkflowNode {
                node_id: node.node_id,
                plugin_id: node.plugin_id,
                object_path: node.object_path,
                binding: node.binding,
                schema_hash: node.schema_hash,
                schema_version: node.schema_version,
                policy_revision: node.policy_revision,
                condition: node.condition,
                input_ports,
            })
        })
        .collect()
}

fn control_next_status(
    method: &str,
    run: &og::WorkflowRun,
    _force: bool,
    owned: bool,
) -> Result<(og::WorkflowRunStatus, Option<String>), RuntimeError> {
    if run.status.terminal() {
        return Err(RuntimeError::before_effect(anyhow::anyhow!(
            "workflow run is terminal"
        )));
    }
    let in_flight = run
        .tasks
        .iter()
        .any(|task| matches!(task.status, og::TaskStatus::Running | og::TaskStatus::Leased));
    match method {
        "pause_workflow_run" => {
            if run.status == og::WorkflowRunStatus::Paused {
                Ok((og::WorkflowRunStatus::Paused, None))
            } else if in_flight {
                Ok((og::WorkflowRunStatus::PauseRequested, None))
            } else {
                Ok((og::WorkflowRunStatus::Paused, None))
            }
        }
        "resume_workflow_run" => {
            if matches!(
                run.status,
                og::WorkflowRunStatus::Paused | og::WorkflowRunStatus::PauseRequested
            ) {
                if owned {
                    Ok((og::WorkflowRunStatus::Queued, None))
                } else {
                    Ok((
                        og::WorkflowRunStatus::NeedsReview,
                        Some(
                            "resumed ownerless run; awaiting explicit run_workflow_node or checkpoint continuation"
                                .into(),
                        ),
                    ))
                }
            } else {
                Err(RuntimeError::before_effect(anyhow::anyhow!(
                    "run is not paused"
                )))
            }
        }
        "cancel_workflow_run" => {
            if in_flight {
                Ok((og::WorkflowRunStatus::CancelRequested, None))
            } else {
                Ok((
                    og::WorkflowRunStatus::Cancelled,
                    Some(
                        "cancelled by verified control; effects are not undone".into(),
                    ),
                ))
            }
        }
        _ => Err(RuntimeError::unsupported("unknown run control")),
    }
}

fn active_gate(task: &og::WorkflowTask) -> bool {
    task.status == og::TaskStatus::NeedsReview && task.attempts.is_empty() && task.checkpoint_id.is_some()
}

fn pending_checkpoint_count(run: &og::WorkflowRun) -> u32 {
    run.tasks.iter().filter(|task| active_gate(task)).count() as u32
}

fn cancel_pending_gate(
    ctx: &BackendContext<'_>,
    run: &mut og::WorkflowRun,
) -> Result<Option<og::PendingCheckpoint>, RuntimeError> {
    if run.status != og::WorkflowRunStatus::Cancelled {
        return Ok(None);
    }
    let Some(task) = run.tasks.iter_mut().find(|task| active_gate(task)) else { return Ok(None) };
    let id = task.checkpoint_id.as_deref().context("missing checkpoint id")?;
    let record = ctx.runtime.core().orchestration_get(
        &state_scope(ctx.caller), DOMAIN, &format!("checkpoint:{id}"),
    )?.context("pending checkpoint disappeared")?;
    let mut gate: og::PendingCheckpoint = serde_json::from_value(record.value)?;
    if gate.status != og::CheckpointStatus::Pending || gate.revision != record.revision
        || gate.checkpoint_id != id || gate.task_id != task.task_id
        || gate.run_id != run.run_id || gate.requester_scope != run.spec.requestor
    {
        return Err(RuntimeError::denied("stale workflow checkpoint"));
    }
    gate.status = og::CheckpointStatus::Cancelled;
    gate.revision = gate.revision.checked_add(1).context("checkpoint revision exhausted")?;
    gate.consumed_at = Some(now_rfc3339());
    gate.consumed_decision = Some(og::CheckpointDecision::Cancel);
    task.status = og::TaskStatus::Skipped;
    task.reason = Some("workflow cancelled while awaiting input".into());
    Ok(Some(gate))
}

// ── Legacy bounded-step execution (preserved; dispatch now uses FUSE) ─────

impl Workflows {
    async fn start(
        &self,
        ctx: &BackendContext<'_>,
        store: Arc<CozoGraphShuttle>,
        input: StartWorkflowInput,
    ) -> Result<BackendOutcome, RuntimeError> {
        super::require(
            input.workflow_id.len() <= 256
                && declared_workflows(ctx.runtime)?
                    .iter()
                    .any(|workflow| workflow.id == input.workflow_id),
            "unknown workflow",
        )?;
        let raw = input
            .params
            .as_ref()
            .and_then(|value| value.get("steps"))
            .and_then(Value::as_array)
            .context("params.steps must contain executable bindings")?;
        super::require(
            !raw.is_empty() && raw.len() <= 32,
            "workflow requires 1-32 steps",
        )?;
        let mut steps = Vec::with_capacity(raw.len());
        for value in raw {
            let step = value.as_str().context("workflow steps must be strings")?;
            let (agent, operation, arguments) = parse_step(step)?;
            let method = cognitive_agents::catalog_agent_method(&agent, &operation)
                .context("workflow step is not a cognitive catalog method")?;
            let name = cognitive_agents::agent_method_name(&agent, &operation);
            ctx.runtime
                .authorize_nested(ctx.caller, "cognitive", &name)
                .await?;
            let argument_schema = serde_json::to_value(&method.declaration.args)?;
            jsonschema::validator_for(&argument_schema)
                .map_err(|error| {
                    anyhow::anyhow!("invalid sealed workflow argument schema: {error}")
                })?
                .validate(&arguments)
                .map_err(|error| anyhow::anyhow!("invalid workflow step arguments: {error}"))?;
            steps.push(step.to_owned());
        }
        let permit = self
            .inner
            .slots
            .clone()
            .try_acquire_owned()
            .context("workflow execution capacity exhausted")?;
        let execution_id = Uuid::new_v4().to_string();
        let shared_store = cozo(ctx.runtime).map_err(RuntimeError::before_effect)?;
        let shared_slot = SlotGuard::acquire(
            shared_store.clone(),
            "agent",
            execution_id.clone(),
            RUN_AGENT_SLOT_TTL_SECONDS,
        )
        .map_err(RuntimeError::before_effect)?;
        let legacy_scope = orchestration_scope(ctx.caller);
        let reservation_id = format!("legacy:{execution_id}");
        let budget_guard = BudgetGuard::reserve(
            shared_store.clone(),
            legacy_scope.clone(),
            &execution_id,
            &reservation_id,
            0,
            0,
            steps.len() as u32,
        )
        .map_err(RuntimeError::before_effect)?;
        let accepted_at = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Nanos, true);
        let row = WorkflowExecutionRecord {
            scope: scope(ctx.caller),
            execution_id: execution_id.clone(),
            workflow_id: input.workflow_id.clone(),
            owner_epoch: self.inner.epoch.clone(),
            status: "queued".into(),
            revision: 0,
            document: json!({"accepted_at":accepted_at,"steps":steps,"completed_steps":0,"in_flight":false,"actions":[],"reason":null,"episode_committed":false}),
        };
        super::require(
            serde_json::to_vec(&row.document)?.len() <= 128 * 1024,
            "workflow parameters exceed capacity",
        )?;
        ctx.caller
            .authority
            .revalidate()
            .await
            .map_err(|error| RuntimeError::denied(error.to_string()))?;
        if self.inner.shutting_down.load(Ordering::Acquire) {
            return Err(RuntimeError::before_effect(anyhow::anyhow!(
                "workflow controller is shutting down; legacy run admission refused"
            )));
        }
        let persist = row.clone();
        let authority = ctx.caller.authority.clone();
        let handle = tokio::runtime::Handle::current();
        tokio::task::spawn_blocking(move || {
            handle.block_on(authority.revalidate())?;
            store.put_workflow_execution(&persist, None)?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .map_err(|error| RuntimeError::unknown(error.into()))?
        .map_err(RuntimeError::unknown)?;
        budget_guard.commit();
        let execution = Arc::new(Execution {
            row: Mutex::new(row),
            caller: ctx.caller.for_background(),
            started: AtomicBool::new(false),
            available: AtomicBool::new(true),
            changed: Notify::new(),
            _slot: permit,
            _shared_slot: shared_slot,
        });
        let legacy_detail = WorkflowActivityDetail {
            outcome: Some("queued".into()),
            ..WorkflowActivityDetail::default()
        };
        append_activity_logged(
            ctx.runtime,
            &legacy_scope,
            &input.workflow_id,
            &execution_id,
            None,
            None,
            "legacy.queued",
            "queued",
            None,
            None,
            &legacy_detail,
        );
        self.inner
            .active
            .lock()
            .map_err(|_| anyhow::anyhow!("workflow owner poisoned after durable admission"))?
            .insert(execution_id.clone(), execution);
        let result = serde_json::to_value(StartWorkflowOutput {
            accepted: true,
            execution_id: execution_id.clone(),
            workflow_id: input.workflow_id,
            status: WorkflowExecutionStatus::Queued,
            accepted_at,
        })?;
        let mut outcome = super::outcome(
            result,
            BackendStateUpdate::Unchanged,
            super::private_scope(ctx),
        );
        outcome.guard = Some(Box::new(AdmissionGuard {
            owner: self.inner.clone(),
            id: execution_id,
        }));
        Ok(outcome)
    }

    async fn transition(
        &self,
        ctx: &BackendContext<'_>,
        store: Arc<CozoGraphShuttle>,
        method: &str,
        workflow: String,
        exact: Option<String>,
        force: bool,
    ) -> Result<BackendOutcome, RuntimeError> {
        let candidates: Vec<_> = self
            .inner
            .active
            .lock()
            .map_err(|_| anyhow::anyhow!("workflow owner poisoned"))?
            .values()
            .cloned()
            .collect();
        let mut found = Vec::new();
        for execution in candidates {
            let row = execution.row.lock().await;
            if row.scope == scope(ctx.caller)
                && row.workflow_id == workflow
                && exact.as_ref().is_none_or(|id| id == &row.execution_id)
                && execution.started.load(Ordering::Acquire)
            {
                found.push(execution.clone());
            }
        }
        super::require(
            found.len() == 1,
            "workflow transition requires one live execution in the exact caller session",
        )?;
        let execution = found.pop().context("workflow execution missing")?;
        let mut row = execution.row.lock().await;
        super::require(
            execution.available.load(Ordering::Acquire),
            "workflow execution owner stopped",
        )?;
        ctx.caller
            .authority
            .revalidate()
            .await
            .map_err(|error| RuntimeError::denied(error.to_string()))?;
        let in_flight = row.document["in_flight"]
            .as_bool()
            .context("workflow in-flight state corrupt")?;
        let mut next = transition_status(&row.status, method, in_flight, force)?;
        if method == "resume_workflow" && !row.document["pending_child"].is_null() {
            // Unlike authored graph nodes these steps have no parent-run
            // callback. Resume observes one pinned child; never dispatch it again.
            let pending = PendingChild::deserialize(&row.document["pending_child"])?;
            let index = row.document["completed_steps"].as_u64().context("missing workflow step count")?;
            let step = row.document["steps"][index as usize].as_str().context("pending step missing")?;
            let (agent, operation, _) = parse_step(step)?;
            let binding = cognitive_agents::catalog_agent_method(&agent, &operation)
                .filter(|m| m.declaration.name == pending.method)
                .ok_or_else(|| RuntimeError::denied("pending workflow step changed"))?;
            let revision = row.revision;
            drop(row);
            let verdict = pending.observe(ctx, binding).await?;
            row = execution.row.lock().await;
            super::require(
                row.revision == revision && row.status == "paused"
                    && execution.available.load(Ordering::Acquire)
                    && !self.inner.shutting_down.load(Ordering::Acquire),
                "workflow changed during child observation",
            )?;
            let mut candidate = row.clone();
            next = verdict.apply(&mut candidate.document, &row.status, pending.method, pending.duration_ms)?;
            persist_update(store, &execution, &mut candidate, next, false, None)
                .await
                .map_err(RuntimeError::unknown)?;
            *row = candidate;
        } else {
            let reason = row.document["pending_child"]["workstack_id"].as_str().and_then(|id| match method {
                "cancel_workflow" => Some(format!("workflow cancelled; child {id} may still complete")),
                "pause_workflow" => Some(format!("paused by request while waiting for {id}; resume checks that request only")),
                _ => None,
            });
            persist_update(store, &execution, &mut row, next, in_flight, reason.as_deref())
                .await
                .map_err(RuntimeError::unknown)?;
        }
        let legacy_scope = orchestration_scope(&execution.caller);
        let legacy_detail = WorkflowActivityDetail {
            outcome: Some(next.into()),
            reason: row.document["reason"].as_str().map(str::to_owned),
            ..WorkflowActivityDetail::default()
        };
        append_activity_logged(
            ctx.runtime,
            &legacy_scope,
            &row.workflow_id,
            &row.execution_id,
            None,
            None,
            "legacy.control",
            next,
            None,
            None,
            &legacy_detail,
        );
        let result = serde_json::to_value(WorkflowTransitionOutput {
            execution_id: row.execution_id.clone(),
            workflow_id: row.workflow_id.clone(),
            status: status(&row.status)?,
            revision: row.revision,
            in_flight,
        })?;
        drop(row);
        execution.changed.notify_one();
        Ok(super::outcome(
            result,
            BackendStateUpdate::Unchanged,
            super::private_scope(ctx),
        ))
    }

    async fn execute(&self, runtime: &Runtime, execution: &Execution) -> Result<()> {
        let started = Instant::now();
        let started_at = chrono::Utc::now();
        let store = self.store(runtime).await?;
        loop {
            ensure!(
                execution.available.load(Ordering::Acquire),
                "workflow durable owner unavailable"
            );
            let notified = execution.changed.notified();
            let row = execution.row.lock().await;
            if terminal(&row.status) {
                break;
            }
            if self.inner.shutting_down.load(Ordering::Acquire) {
                // Preserve the durable phase for reconciliation; never start a
                // new step after shutdown admission has closed.
                break;
            }
            if row.status == "paused" {
                drop(row);
                notified.await;
                continue;
            }
            drop(row);
            let permit = self
                .inner
                .workers
                .acquire()
                .await
                .context("workflow worker pool closed")?;
            let mut row = execution.row.lock().await;
            if terminal(&row.status) {
                break;
            }
            if row.status == "paused" {
                drop(row);
                drop(permit);
                continue;
            }
            let steps: Vec<String> = serde_json::from_value(row.document["steps"].clone())?;
            let index = row.document["completed_steps"]
                .as_u64()
                .context("workflow completed-step counter corrupt")?
                as usize;
            if index == steps.len() {
                persist_update(store.clone(), execution, &mut row, "succeeded", false, None)
                    .await?;
                break;
            }
            let step = steps
                .get(index)
                .context("workflow step index out of bounds")?;
            let (agent, operation, args) = parse_step(step)?;
            let binding = cognitive_agents::catalog_agent_method(&agent, &operation)
                .context("workflow catalog binding disappeared")?;
            let name = cognitive_agents::agent_method_name(&agent, &operation);
            if let Err(error) = runtime
                .authorize_nested(&execution.caller, "cognitive", &name)
                .await
            {
                persist_update(
                    store.clone(),
                    execution,
                    &mut row,
                    "failed",
                    false,
                    Some(&bounded(&error.to_string(), 512)),
                )
                .await?;
                break;
            }
            persist_update(store.clone(), execution, &mut row, "running", true, None).await?;
            drop(row);
            let at = Instant::now();
            let operation_id = Uuid::new_v4();
            {
                let op_text = operation_id.to_string();
                let legacy_detail = WorkflowActivityDetail {
                    outcome: Some("dispatched".into()),
                    ..WorkflowActivityDetail::default()
                };
                let row_snapshot = execution.row.lock().await;
                append_activity_logged(
                    runtime,
                    &orchestration_scope(&execution.caller),
                    &row_snapshot.workflow_id,
                    &row_snapshot.execution_id,
                    None,
                    None,
                    "legacy.dispatch",
                    "running",
                    Some(&op_text),
                    None,
                    &legacy_detail,
                );
            }
            let legacy_execution_id = execution.row.lock().await.execution_id.clone();
            let attribution = attribution_for(
                &execution.caller,
                "workflow-legacy-step",
                &legacy_execution_id,
                &name,
                &operation_id.to_string(),
                &legacy_execution_id,
                None,
            );
            let checkpoint = workflow_checkpoint(
                &execution.caller,
                "cognitive",
                &name,
                &args,
                attribution,
            )?;
            let outcome = tokio::time::timeout(
                Duration::from_secs(STEP_TIMEOUT_SECS),
                runtime.invoke_fuse_with_checkpoint(
                    &execution.caller,
                    "cognitive",
                    &name,
                    args,
                    operation_id,
                    checkpoint,
                ),
            )
            .await;
            drop(permit);
            let mut row = execution.row.lock().await;
            ensure!(
                execution.available.load(Ordering::Acquire),
                "workflow ownership lost while a step was in flight"
            );
            let timed_out = outcome.is_err();
            let verdict = match outcome {
                Ok(Ok(result)) => child_verdict(binding, operation_id, &result.receipt, &result.result),
                Ok(Err(error)) if error.outcome_unknown() => ChildVerdict::Unknown(None),
                Ok(Err(_)) => ChildVerdict::Failed(None),
                Err(_) => ChildVerdict::TimedOut,
            };
            let mut candidate = row.clone();
            candidate.document["deadline_exceeded"] = Value::Bool(timed_out);
            let next = verdict.apply(&mut candidate.document, &row.status, name, at.elapsed().as_millis() as u64)?;
            persist_update(store.clone(), execution, &mut candidate, next, false, None).await?;
            *row = candidate;
            let legacy_detail = WorkflowActivityDetail {
                outcome: Some(next.into()),
                reason: row.document["reason"].as_str().map(str::to_owned),
                ..WorkflowActivityDetail::default()
            };
            let op_text = operation_id.to_string();
            append_activity_logged(
                runtime,
                &orchestration_scope(&execution.caller),
                &row.workflow_id,
                &row.execution_id,
                None,
                None,
                "legacy.outcome",
                next,
                Some(&op_text),
                None,
                &legacy_detail,
            );
        }
        let row = execution.row.lock().await.clone();
        if !terminal(&row.status) {
            // Shutdown fences this owner. An outstanding request is not a
            // failed run and must not acquire a terminal episode.
            return Ok(());
        }
        let actions: Vec<RunAction> = serde_json::from_value(row.document["actions"].clone())?;
        let run = RunRecord {
            status: match row.status.as_str() {
                "succeeded" => RunStatus::Succeeded,
                "cancelled" => RunStatus::Dropped,
                "outcome_unknown" if row.document["deadline_exceeded"].as_bool() == Some(true) => {
                    RunStatus::Timeout
                }
                _ => RunStatus::Failed,
            },
            trigger_id: row.execution_id.clone(),
            topic_ref: blake3::Hash::from(blake3::derive_key(
                "opdbus workstack execution v1",
                format!("{}:{}", row.workflow_id, row.execution_id).as_bytes(),
            ))
            .to_hex()
            .to_string(),
            queued_ms: 0,
            duration_ms: started.elapsed().as_millis() as u64,
            tokens_in: 0,
            tokens_out: 0,
            reason: row.document["reason"].as_str().map(str::to_owned),
            actions,
        };
        let episode = build_completed_agent_run(CompletedAgentRun {
            scope: row.scope.clone(),
            trigger_id: row.execution_id.clone(),
            goal_text: row.workflow_id.clone(),
            summary: row.document["summary"].as_str().unwrap_or_default().into(),
            tools: run
                .actions
                .iter()
                .map(|action| action.method.clone())
                .collect(),
            started_at,
            ended_at: chrono::Utc::now(),
            run,
        })?;
        let published = runtime
            .chat()
            .commit_episode(runtime, &execution.caller, episode)
            .await;
        let mut row = execution.row.lock().await;
        let mut candidate = row.clone();
        candidate.document["episode_committed"] = Value::Bool(published.is_ok());
        if let Err(error) = published {
            candidate.document["episode_error"] = Value::String(bounded(&error.to_string(), 512));
        }
        let terminal_status = row.status.clone();
        persist_update(
            store,
            execution,
            &mut candidate,
            &terminal_status,
            false,
            None,
        )
        .await?;
        *row = candidate;
        let legacy_detail = WorkflowActivityDetail {
            outcome: Some(terminal_status.clone()),
            reason: row.document["reason"].as_str().map(str::to_owned),
            ..WorkflowActivityDetail::default()
        };
        append_activity_logged(
            runtime,
            &orchestration_scope(&execution.caller),
            &row.workflow_id,
            &row.execution_id,
            None,
            None,
            "legacy.finalized",
            &terminal_status,
            None,
            None,
            &legacy_detail,
        );
        Ok(())
    }
}

async fn persist_update(
    store: Arc<CozoGraphShuttle>,
    execution: &Execution,
    row: &mut WorkflowExecutionRecord,
    status: &str,
    in_flight: bool,
    reason: Option<&str>,
) -> Result<()> {
    let expected = row.revision;
    let mut next = row.clone();
    next.revision = expected
        .checked_add(1)
        .context("workflow revision overflow")?;
    next.status = status.into();
    next.document["in_flight"] = Value::Bool(in_flight);
    if let Some(reason) = reason {
        next.document["reason"] = Value::String(reason.into());
    }
    let committed = next.clone();
    let result = tokio::task::spawn_blocking(move || {
        store.put_workflow_execution(&committed, Some(expected))
    })
    .await;
    match result {
        Ok(Ok(())) => {
            *row = next;
            Ok(())
        }
        Ok(Err(error)) => {
            execution.available.store(false, Ordering::Release);
            execution.changed.notify_one();
            Err(error.into())
        }
        Err(error) => {
            execution.available.store(false, Ordering::Release);
            execution.changed.notify_one();
            Err(error.into())
        }
    }
}

fn declared_workflows(runtime: &Runtime) -> Result<Vec<WorkflowSummary>> {
    let schema = super::schema(runtime.catalog(), "workflows")?;
    let state: WorkflowsState = serde_json::from_value(serde_json::to_value(
        op_plugins::projection_seed_state_from_schema(&schema),
    )?)?;
    Ok(serde_json::from_value(state.workflows)?)
}

fn parse_step(step: &str) -> Result<(String, String, Value)> {
    let (binding, args) = step.split_once('|').unwrap_or((step, ""));
    ensure!(
        binding.len() <= 256 && args.len() <= 16 * 1024,
        "workflow step exceeds byte bounds"
    );
    let (agent, operation) = binding
        .trim()
        .split_once('.')
        .context("expected agent.operation binding")?;
    ensure!(
        !agent.trim().is_empty() && !operation.trim().is_empty(),
        "empty workflow binding"
    );
    let arguments = if args.trim().is_empty() {
        json!({})
    } else {
        serde_json::from_str(args)?
    };
    ensure!(
        arguments.is_object(),
        "workflow step arguments must be an object"
    );
    Ok((agent.trim().into(), operation.trim().into(), arguments))
}

#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct PendingChild {
    method: String,
    workstack_id: String,
    duration_ms: u64,
}

impl PendingChild {
    async fn observe(
        &self, ctx: &BackendContext<'_>, binding: &CatalogAgentMethod,
    ) -> Result<ChildVerdict, RuntimeError> {
        ctx.runtime.authorize_nested(ctx.caller, AGENT_DOMAIN, "get_workstack").await?;
        let (child, envelope) = AgentController::new(ctx.runtime)
            .load_workstack(&state_scope(ctx.caller), &self.workstack_id)?
            .ok_or_else(|| RuntimeError::denied("workflow child unavailable"))?;
        if child.workstack_id != self.workstack_id || child.revision != envelope.revision {
            return Err(RuntimeError::denied("workflow child binding changed"));
        }
        if child.budget.deadline_unix_ms <= chrono::Utc::now().timestamp_millis() {
            return Ok(ChildVerdict::Unknown(Some(self.workstack_id.clone())));
        }
        let result = crate::runtime_cognitive::project_catalog_child(ctx, binding, child).await?;
        Ok(catalog_verdict(binding, result))
    }
}

#[derive(Debug, PartialEq, Eq)]
enum ChildVerdict {
    Succeeded(Option<String>),
    Failed(Option<String>),
    Pending(String, WorkstackLifecycle),
    Unknown(Option<String>),
    TimedOut,
}

fn child_verdict(
    binding: &CatalogAgentMethod, operation_id: Uuid, receipt: &MethodExecutionReceipt, result: &Value,
) -> ChildVerdict {
    use ChildVerdict::*;
    if receipt.validate_attribution("cognitive", &binding.declaration.name).is_err()
        || receipt.operation_id != operation_id.to_string() || receipt.result != *result
    {
        return Unknown(None);
    }
    match (binding.category.as_str(), binding.operation.as_str()) {
        ("orchestration", "list" | "list_steps") => match CatalogWorkflowListOutput::deserialize(result) {
            Ok(list) if list.workflow_agent == binding.agent_type => Succeeded(None),
            _ => Unknown(None),
        },
        ("orchestration", "validate") => match CatalogWorkflowValidateOutput::deserialize(result) {
            Ok(r) if r.workflow_agent == binding.agent_type => {
                if r.valid && r.errors.is_empty() { Succeeded(None) } else { Failed(None) }
            }
            _ => Unknown(None),
        },
        ("persona" | "execution", _) | ("orchestration", "run" | "run_workflow") => {
            match CatalogRequestOutput::deserialize(result) {
                Ok(r) => catalog_verdict(binding, r),
                Err(_) => Unknown(None),
            }
        }
        _ => Unknown(None),
    }
}

fn catalog_verdict(binding: &CatalogAgentMethod, result: CatalogRequestOutput) -> ChildVerdict {
    use ChildVerdict::*;
    use WorkstackLifecycle as L;
    if result.agent_type != binding.agent_type || result.operation != binding.operation {
        return Unknown(None);
    }
    let canonical = |id: &str| Uuid::parse_str(id).is_ok_and(|uuid| uuid.to_string() == id);
    if !result.workstack_id.strip_prefix("workstack:").is_some_and(canonical) {
        return if result.workstack_id.is_empty() && result.outcome == Some(MethodOutcome::Refused) {
            Failed(None)
        } else {
            Unknown(None)
        };
    }
    match (result.lifecycle, result.outcome) {
        (L::Satisfied, Some(MethodOutcome::Available)) => {
            let proven = result.terminal_success()
                && (binding.category != "persona" || result.specialist.as_ref()
                    .is_some_and(|s| !s.persona.name.trim().is_empty()))
                && result.evidence.iter().all(|e| {
                    e.digest.as_deref().is_some_and(|d| op_agents::agent::validate_hex_digest(d).is_ok())
                        && match e.kind.as_str() {
                            "identity_sled.execute_in_owned_container" | "workflows.run_workflow" => canonical(&e.reference),
                            "workflow_terminal" => e.reference.strip_prefix("run:").is_some_and(canonical),
                            _ => true,
                        }
                })
                && result.receipt_refs.iter().all(|id| result.evidence.iter().any(|e| &e.reference == id));
            if proven { Succeeded(Some(result.workstack_id)) } else { Unknown(Some(result.workstack_id)) }
        }
        (L::Failed | L::Cancelled, Some(MethodOutcome::Available)) => Failed(Some(result.workstack_id)),
        (L::Accepted | L::Led | L::Working | L::Blocked | L::NeedsReview | L::Paused | L::CancelRequested,
            Some(MethodOutcome::Available | MethodOutcome::NeedsReview)) => Pending(result.workstack_id, result.lifecycle),
        _ => Unknown(Some(result.workstack_id)),
    }
}

impl ChildVerdict {
    fn apply(self, doc: &mut Value, status: &str, method: String, duration_ms: u64) -> Result<&'static str> {
        let success = matches!(self, Self::Succeeded(_));
        let (next, reason) = match self {
            Self::Pending(id, lifecycle) => {
                if status == "cancel_requested" {
                    ("cancelled", Some(format!("workflow cancelled; child {id} may still complete")))
                } else {
                    let pause = if status == "pause_requested" { "paused by request; " } else { "" };
                    let reason = format!("{pause}child {id} is {}; resume checks that request only", lifecycle.as_str());
                    doc["pending_child"] = serde_json::to_value(PendingChild { method, workstack_id: id, duration_ms })?;
                    doc["reason"] = Value::String(reason);
                    return Ok("paused");
                }
            }
            Self::Succeeded(id) => {
                let completed = doc["completed_steps"].as_u64().context("missing workflow step count")?;
                doc["completed_steps"] = json!(completed + 1);
                doc["summary"] = Value::String(format!("{} completed", id.as_deref().unwrap_or(&method)));
                let next = match status {
                    "cancel_requested" => "cancelled",
                    "pause_requested" => "paused",
                    _ => "queued",
                };
                (next, None)
            }
            Self::Failed(id) => ("failed", Some(format!("{} failed or refused", id.as_deref().unwrap_or(&method)))),
            Self::Unknown(id) => ("outcome_unknown", Some(format!(
                "{} outcome unproven; no retry", id.as_deref().unwrap_or(&method)
            ))),
            Self::TimedOut => ("outcome_unknown", Some("step deadline exceeded; effects may have occurred; no retry".into())),
        };
        doc["pending_child"] = Value::Null;
        doc["reason"] = json!(reason);
        doc["actions"].as_array_mut().context("workflow actions corrupt")?
            .push(serde_json::to_value(RunAction { method, ok: success, duration_ms, error: reason })?);
        Ok(next)
    }
}

fn transition_status(
    status: &str,
    method: &str,
    in_flight: bool,
    force: bool,
) -> Result<&'static str> {
    ensure!(!terminal(status), "workflow execution is terminal");
    match method {
        "pause_workflow"
            if matches!(status, "queued" | "running" | "paused" | "pause_requested") =>
        {
            Ok(if in_flight {
                "pause_requested"
            } else {
                "paused"
            })
        }
        "resume_workflow" if matches!(status, "paused" | "pause_requested") => {
            Ok(if in_flight { "running" } else { "queued" })
        }
        "cancel_workflow" => {
            ensure!(
                !in_flight || force,
                "in-flight cancellation requires force=true; completed effects cannot be undone"
            );
            Ok(if in_flight {
                "cancel_requested"
            } else {
                "cancelled"
            })
        }
        _ => bail!("invalid workflow transition from {status}"),
    }
}

fn summary(row: &WorkflowExecutionRecord, owned: bool) -> Result<WorkflowExecutionSummary> {
    let interrupted = !owned && !terminal(&row.status);
    Ok(WorkflowExecutionSummary {
        execution_id: row.execution_id.clone(),
        workflow_id: row.workflow_id.clone(),
        status: if interrupted {
            WorkflowExecutionStatus::Interrupted
        } else {
            status(&row.status)?
        },
        revision: row.revision,
        accepted_at: row.document["accepted_at"]
            .as_str()
            .context("workflow accepted timestamp missing")?
            .into(),
        completed_steps: row.document["completed_steps"]
            .as_u64()
            .context("workflow completed-step counter missing")? as usize,
        in_flight: row.document["in_flight"]
            .as_bool()
            .context("workflow phase missing")?,
        reason: if interrupted {
            Some(match row.document["pending_child"]["workstack_id"].as_str() {
                Some(id) => format!("execution owner unavailable; inspect child {id}; never auto-replayed"),
                None => "execution owner unavailable; retained phase may have caused effects; never auto-replayed".into(),
            })
        } else {
            row.document["reason"].as_str().map(str::to_owned)
        },
        episode_committed: row.document["episode_committed"].as_bool().unwrap_or(false),
        episode_error: row.document["episode_error"].as_str().map(str::to_owned),
    })
}

fn bounded(text: &str, maximum: usize) -> String {
    let mut end = text.len().min(maximum);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_owned()
}
