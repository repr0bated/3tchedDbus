//! Bounded, event-driven workflow execution over the existing episode Cozo for
//! legacy steps and core orchestration records for authored object graphs.
//! No restart replay, no ambient identity, and no retry after uncertainty.
use crate::{
    core::{BackendStateUpdate, BridgeCore, MethodOperation, StateScope},
    runtime::{
        BackendContext, BackendOutcome, CallCheckpoint, CallClass, CheckpointEvidenceOwner,
        CheckpointPolicy, CheckpointStage, GroundedOutcome, Runtime, RuntimeError, RuntimeResult,
        VerifiedCaller,
    },
};
use anyhow::{Context, Result, bail, ensure};
use op_agents::object_graph as og;
use op_cozo_store::{
    CozoGraphShuttle, EpisodeScope, ObjectGraphEdgeRow, ObjectGraphNodeRow, OrchestrationScope,
    StoredObjectWorkflow, StoredPendingCheckpoint, StoredWorkflowRun, WorkflowActivityRow,
    WorkflowExecutionRecord,
};
use op_execution_tracker::DelegationAttribution;
use op_plugins::state_plugins::{
    cognitive_agents,
    ctl_plane_chatbot::{RunAction, RunRecord, RunStatus},
    ctl_plane_chatbot_methods::{CompletedAgentRun, build_completed_agent_run},
    workflows_plugin::*,
};
use op_state_store::method_receipt::MethodExecutionReceipt;
use op_state_store::{PluginSchema, SideEffect};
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
const MODEL_SLOT_TTL_SECONDS: u64 = 300;

#[derive(Clone)]
pub(super) struct Workflows {
    inner: Arc<Inner>,
}
struct Inner {
    epoch: String,
    /// 64 total expanded tasks/nodes across all runs and both domains.
    slots: Arc<Semaphore>,
    workers: Semaphore,
    /// At most two model calls at once; operations-only graphs need none.
    model_calls: Semaphore,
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
        _runtime: &Runtime,
        caller: &VerifiedCaller,
        target: &crate::runtime::CheckpointTarget,
        _stage: CheckpointStage,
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

fn node_requires_model_slot(
    plugin_id: &str,
    method: &str,
    agent_label: Option<&String>,
) -> bool {
    agent_label.is_some()
        || matches!(plugin_id, "agents" | "jev" | "ai_sdk" | "llm")
        || method.contains("judge")
        || method.contains("infer")
        || method.starts_with("complete")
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
    mirror_run(store, scope, &run)?;
    let mirrored = store
        .get_workflow_run(scope, run_id)?
        .context("cozo workflow run unavailable after sync")?;
    let body: og::WorkflowRun = serde_json::from_str(&mirrored.body_json)?;
    Ok(Some(body))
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

fn sync_checkpoint_from_core(
    store: &CozoGraphShuttle,
    core: &BridgeCore,
    scope: &OrchestrationScope,
    checkpoint_id: &str,
) -> Result<Option<og::PendingCheckpoint>> {
    let state = StateScope::Private {
        principal_id: scope.principal_id.clone(),
        session_id: scope.session_id.clone(),
    };
    let Some(record) =
        core.orchestration_get(&state, DOMAIN, &format!("checkpoint:{checkpoint_id}"))?
    else {
        return Ok(None);
    };
    let checkpoint: og::PendingCheckpoint = serde_json::from_value(record.value)?;
    let run_key = format!("run:{}", checkpoint.run_id);
    let workflow_id = core
        .orchestration_get(&state, DOMAIN, &run_key)?
        .and_then(|record| {
            serde_json::from_value::<og::WorkflowRun>(record.value)
                .ok()
                .map(|run| run.pins.workflow_id)
        })
        .unwrap_or_default();
    mirror_checkpoint(store, scope, &workflow_id, &checkpoint, &now_rfc3339())?;
    let row = store
        .get_pending_checkpoint(scope, checkpoint_id)?
        .context("cozo checkpoint unavailable after sync")?;
    let body: og::PendingCheckpoint = serde_json::from_str(&row.body_json)?;
    Ok(Some(body))
}

impl Workflows {
    pub(super) fn new() -> Self {
        Self {
            inner: Arc::new(Inner {
                epoch: Uuid::new_v4().to_string(),
                slots: Arc::new(Semaphore::new(64)),
                workers: Semaphore::new(2),
                model_calls: Semaphore::new(2),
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
            if run.status.terminal()
                || run.status == og::WorkflowRunStatus::NeedsReview
                || self.run_owned(&run.run_id)
            {
                // Pending approval/input checkpoints are durable continuations,
                // not stale leases; they remain resumable across restart.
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
        let mut authorized = BTreeSet::new();
        let mut capability_cache: HashMap<String, bool> = HashMap::new();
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
            let mut declared_caps = BTreeSet::new();
            let mut read_capability = None;
            for (name, declaration) in methods {
                // Every sealed plugin and its declared operations are exposed;
                // authority is checked at validation/execution, not hidden here.
                visible.insert(name.clone());
                if let Some(capability) = &declaration.required_capability {
                    declared_caps.insert(capability.clone());
                    if declaration.side_effect == SideEffect::Read {
                        read_capability.get_or_insert_with(|| capability.clone());
                    }
                }
            }
            if read_capability.is_none() {
                read_capability = schema
                    .capabilities
                    .keys()
                    .find(|capability| capability.contains(".read") || capability.contains(".get"))
                    .cloned()
                    .or_else(|| schema.capabilities.keys().min().cloned());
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
                Ok(discovered) => {
                    if discovered.is_empty() {
                        unresolved.push(UnresolvedObject {
                            plugin_id: entry.id.clone(),
                            reason: "plugin schema declares no composable operation or readable property".into(),
                        });
                        continue;
                    }
                    let mut plugin_caps = declared_caps;
                    for node in &discovered {
                        match &node.binding {
                            og::ObjectBinding::Operation {
                                required_capability, ..
                            }
                            | og::ObjectBinding::AgentRecord {
                                required_capability, ..
                            } => {
                                plugin_caps.insert(required_capability.clone());
                            }
                            og::ObjectBinding::ReadProperty { read_capability, .. } => {
                                plugin_caps.insert(read_capability.clone());
                            }
                        }
                    }
                    for capability in &plugin_caps {
                        let granted = match capability_cache.get(capability) {
                            Some(granted) => *granted,
                            None => {
                                let granted = ctx
                                    .runtime
                                    .require_capability(ctx.caller, capability)
                                    .await
                                    .is_ok();
                                capability_cache.insert(capability.clone(), granted);
                                granted
                            }
                        };
                        if granted {
                            authorized.insert(capability.clone());
                        }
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
        let deadline = input.deadline_seconds.map(|seconds| {
            (now + chrono::Duration::seconds(seconds.min(86_400) as i64))
                .to_rfc3339_opts(chrono::SecondsFormat::Nanos, true)
        });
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
            lead_agent: graph.lead_agent.clone(),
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
        let ready_nodes = compute_ready_nodes(&run);
        run.ready_nodes = ready_nodes;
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
        let ready = compute_ready_nodes(&run);
        if !ready.iter().any(|node_id| node_id == &input.node_id) {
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
        let task_snapshot = run
            .tasks
            .iter()
            .find(|task| task.node_id == input.node_id)
            .cloned()
            .ok_or_else(|| {
                RuntimeError::before_effect(anyhow::anyhow!("workflow task does not exist"))
            })?;
        if self.inner.shutting_down.load(Ordering::Acquire) {
            return Err(RuntimeError::before_effect(anyhow::anyhow!(
                "workflow controller is shutting down; node control refused before durable mutation"
            )));
        }
        // Revalidate current node pins and grants against the sealed catalog.
        let (_, discovered, _, authorized, _) = self
            .discover_scope(ctx, Some(&node.plugin_id))
            .await?;
        match &node.binding {
            og::ObjectBinding::Operation {
                required_capability,
                ..
            } => {
                let matches_current = discovered.iter().any(|candidate| {
                    candidate.plugin_id == node.plugin_id
                        && candidate.object_path == node.object_path
                        && candidate.schema_hash == node.schema_hash
                        && candidate.schema_version == node.schema_version
                        && candidate.policy_revision == node.policy_revision
                        && candidate.binding == node.binding
                        && candidate.input_ports == node.input_ports
                        && candidate.output_ports == node.output_ports
                });
                if !matches_current || !authorized.contains(required_capability) {
                    return Err(RuntimeError::before_effect(anyhow::anyhow!(
                        "workflow node pins are stale or capability is not authorized"
                    )));
                }
                ctx.runtime
                    .require_capability(ctx.caller, required_capability)
                    .await?;
            }
            og::ObjectBinding::ReadProperty {
                read_capability, ..
            } => {
                let matches_current = discovered.iter().any(|candidate| {
                    candidate.plugin_id == node.plugin_id
                        && candidate.object_path == node.object_path
                        && candidate.schema_hash == node.schema_hash
                        && candidate.schema_version == node.schema_version
                        && candidate.policy_revision == node.policy_revision
                        && candidate.binding == node.binding
                        && candidate.input_ports == node.input_ports
                        && candidate.output_ports == node.output_ports
                });
                if !matches_current || !authorized.contains(read_capability) {
                    return Err(RuntimeError::before_effect(anyhow::anyhow!(
                        "workflow read node pins are stale or capability is not authorized"
                    )));
                }
                ctx.runtime
                    .require_capability(ctx.caller, read_capability)
                    .await?;
            }
            og::ObjectBinding::AgentRecord {
                method,
                required_capability,
                ..
            } => {
                let entry = ctx.runtime.catalog().plugin("agents").ok_or_else(|| {
                    RuntimeError::before_effect(anyhow::anyhow!(
                        "agents plugin is not sealed in the catalog"
                    ))
                })?;
                let schema_json = entry.sealed_schema_json.as_deref().ok_or_else(|| {
                    RuntimeError::before_effect(anyhow::anyhow!(
                        "agents plugin has no manifest-pinned schema bytes"
                    ))
                })?;
                let schema: PluginSchema = serde_json::from_str(schema_json).map_err(|error| {
                    RuntimeError::before_effect(anyhow::anyhow!(
                        "agents plugin schema unreadable: {error}"
                    ))
                })?;
                let declaration = schema.methods.get(method).ok_or_else(|| {
                    RuntimeError::before_effect(anyhow::anyhow!(
                        "agent record method is not declared by the sealed agents plugin"
                    ))
                })?;
                if node.plugin_id != "agents"
                    || node.object_path != op_plugins::canonical::plugin_path("agents")
                    || node.schema_hash != entry.schema_hash
                    || node.schema_version != schema.version
                    || declaration.required_capability.as_deref()
                        != Some(required_capability.as_str())
                {
                    return Err(RuntimeError::before_effect(anyhow::anyhow!(
                        "agent record node pins differ from the sealed agents schema"
                    )));
                }
                ctx.runtime
                    .authorize_nested(ctx.caller, "agents", method)
                    .await?;
            }
        }
        // Unsatisfied approval/input gate: commit the durable checkpoint and
        // end this call without dispatching the node.
        if let Some(checkpoint) = &node.checkpoint {
            let gate_missing = match checkpoint {
                og::CheckpointRequirement::Approval { .. } => task_snapshot.checkpoint_id.is_none(),
                og::CheckpointRequirement::Input { .. } => {
                    !run.checkpoint_inputs.contains_key(&node.node_id)
                }
            };
            if gate_missing {
                let checkpoint_id = Uuid::new_v4().to_string();
                let (kind, response_schema, approver_capability, preview) = match checkpoint {
                    og::CheckpointRequirement::Approval {
                        approver_capability,
                        preview,
                    } => (
                        og::CheckpointKind::Approval,
                        None,
                        approver_capability.clone(),
                        preview.clone(),
                    ),
                    og::CheckpointRequirement::Input {
                        approver_capability,
                        preview,
                        response_schema,
                        ..
                    } => (
                        og::CheckpointKind::Input,
                        Some(response_schema.clone()),
                        approver_capability.clone(),
                        preview.clone(),
                    ),
                };
                let prior_receipts = run
                    .tasks
                    .iter()
                    .flat_map(|task| task.attempts.iter())
                    .filter_map(|attempt| attempt.receipt.clone())
                    .collect();
                let created_at = now_rfc3339();
                let pending = og::PendingCheckpoint {
                    checkpoint_id: checkpoint_id.clone(),
                    domain: DOMAIN.into(),
                    run_id: run.run_id.clone(),
                    task_id: task_snapshot.task_id.clone(),
                    node_id: node.node_id.clone(),
                    revision: 1,
                    kind,
                    response_schema,
                    pending_plan_hash: og::pending_hash(&json!(&run.pins.content_digest))
                        .map_err(|error| {
                            RuntimeError::before_effect(anyhow::anyhow!(error.to_string()))
                        })?,
                    arguments_hash: og::pending_hash(&json!(&node.arguments)).map_err(
                        |error| {
                            RuntimeError::before_effect(anyhow::anyhow!(error.to_string()))
                        },
                    )?,
                    requester_scope: run.spec.requestor.clone(),
                    executor_delegation_ref: None,
                    approver_capability,
                    prior_receipts,
                    preview,
                    status: og::CheckpointStatus::Pending,
                    created_at: created_at.clone(),
                    consumed_at: None,
                    consumed_decision: None,
                };
                let checkpoint_key = format!("checkpoint:{checkpoint_id}");
                let checkpoint_writer = core
                    .orchestration_writer(ctx.operation, DOMAIN, &checkpoint_key)
                    .map_err(RuntimeError::before_effect)?;
                core.orchestration_cas(
                    &checkpoint_writer,
                    None,
                    serde_json::to_value(&pending)?,
                )
                .map_err(RuntimeError::before_effect)?;
                if let Err(error) = mirror_checkpoint(
                    &store,
                    &scope,
                    &run.pins.workflow_id,
                    &pending,
                    &created_at,
                ) {
                    tracing::warn!(checkpoint_id = %checkpoint_id, %error, "checkpoint gate Cozo mirror failed; authoritative core record retained");
                }
                let mut candidate = run.clone();
                let task = candidate
                    .tasks
                    .iter_mut()
                    .find(|task| task.task_id == task_snapshot.task_id)
                    .ok_or_else(|| {
                        RuntimeError::before_effect(anyhow::anyhow!("workflow task disappeared"))
                    })?;
                task.status = og::TaskStatus::NeedsReview;
                task.checkpoint_id = Some(checkpoint_id.clone());
                task.reason = Some(format!("pending checkpoint {checkpoint_id}"));
                candidate.status = og::WorkflowRunStatus::NeedsReview;
                candidate.reason = Some(format!("pending checkpoint {checkpoint_id}"));
                candidate.revision = candidate.revision.checked_add(1).ok_or_else(|| {
                    RuntimeError::before_effect(anyhow::anyhow!("run revision exhausted"))
                })?;
                candidate.updated_at = now_rfc3339();
                let ready_nodes = compute_ready_nodes(&candidate);
                candidate.ready_nodes = ready_nodes;
                let writer = core
                    .orchestration_writer(ctx.operation, DOMAIN, &format!("run:{}", run.run_id))
                    .map_err(RuntimeError::before_effect)?;
                core.orchestration_cas(
                    &writer,
                    Some(input.expected_revision),
                    serde_json::to_value(&candidate)?,
                )
                .map_err(RuntimeError::before_effect)?;
                if let Err(error) = mirror_run(&store, &scope, &candidate) {
                    tracing::warn!(run_id = %candidate.run_id, %error, "checkpoint gate run mirror failed");
                }
                let detail = WorkflowActivityDetail {
                    checkpoint_id: Some(checkpoint_id.clone()),
                    outcome: Some("needs_review".into()),
                    reason: candidate.reason.clone(),
                    ..WorkflowActivityDetail::default()
                };
                let _ = append_activity(
                    &store,
                    &scope,
                    &candidate.pins.workflow_id,
                    &candidate.run_id,
                    Some(&task_snapshot.task_id),
                    Some(&node.node_id),
                    "checkpoint.pending",
                    "needs_review",
                    None,
                    None,
                    &detail,
                    &candidate.updated_at,
                );
                let pending_count = pending_checkpoint_count(ctx, &candidate.run_id)?;
                let summary = run_summary(&candidate, pending_count, true);
                return Ok(super::outcome(
                    serde_json::to_value(summary)?,
                    BackendStateUpdate::Unchanged,
                    super::private_scope(ctx),
                ));
            }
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
        let operation_id = match &node.binding {
            og::ObjectBinding::ReadProperty { .. } => None,
            _ => Some(Uuid::new_v4()),
        };
        let attempt_id = Uuid::new_v4().to_string();
        let now = chrono::Utc::now();
        let deadline = (now + chrono::Duration::seconds(STEP_TIMEOUT_SECS as i64))
            .to_rfc3339_opts(chrono::SecondsFormat::Nanos, true);
        let fence = input
            .expected_revision
            .checked_add(1)
            .ok_or_else(|| RuntimeError::before_effect(anyhow::anyhow!("run revision exhausted")))?;
        let mut candidate = run.clone();
        let task = candidate
            .tasks
            .iter_mut()
            .find(|task| task.task_id == task_snapshot.task_id)
            .ok_or_else(|| {
                RuntimeError::before_effect(anyhow::anyhow!("workflow task disappeared"))
            })?;
        task.status = og::TaskStatus::Running;
        task.reason = None;
        task.attempts.push(og::TaskAttempt {
            attempt_id: attempt_id.clone(),
            run_id: candidate.run_id.clone(),
            task_id: task_snapshot.task_id.clone(),
            operation_id: operation_id.map(|id| id.to_string()),
            lease: og::Lease {
                owner_epoch: self.inner.epoch.clone(),
                fence,
                deadline: deadline.clone(),
            },
            status: og::TaskStatus::Running,
            started_at: now.to_rfc3339_opts(chrono::SecondsFormat::Nanos, true),
            finished_at: None,
            receipt: None,
            reason: None,
        });
        candidate.status = og::WorkflowRunStatus::Running;
        candidate.reason = None;
        candidate.revision = fence;
        candidate.updated_at = now.to_rfc3339_opts(chrono::SecondsFormat::Nanos, true);
        let ready_nodes = compute_ready_nodes(&candidate);
        candidate.ready_nodes = ready_nodes;
        let writer = core
            .orchestration_writer(ctx.operation, DOMAIN, &format!("run:{}", candidate.run_id))
            .map_err(RuntimeError::before_effect)?;
        core.orchestration_cas(
            &writer,
            Some(input.expected_revision),
            serde_json::to_value(&candidate)?,
        )
        .map_err(RuntimeError::before_effect)?;
        if let Err(error) = mirror_run(&store, &scope, &candidate) {
            tracing::warn!(run_id = %candidate.run_id, %error, "single node run mirror failed");
        }
        let op_text = operation_id.map(|id| id.to_string());
        let detail = WorkflowActivityDetail {
            attempt_id: Some(attempt_id.clone()),
            lease_fence: Some(fence),
            lease_deadline: Some(deadline),
            task_status: Some("running".into()),
            outcome: Some("leased".into()),
            ..WorkflowActivityDetail::default()
        };
        let _ = append_activity(
            &store,
            &scope,
            &candidate.pins.workflow_id,
            &candidate.run_id,
            Some(&task_snapshot.task_id),
            Some(&node.node_id),
            "node.lease",
            "leased",
            op_text.as_deref(),
            None,
            &detail,
            &candidate.updated_at,
        );
        let pending = pending_checkpoint_count(ctx, &candidate.run_id)?;
        let summary = run_summary(&candidate, pending, true);
        let execution = Arc::new(RunExecution {
            run: Mutex::new(candidate),
            caller: ctx.caller.for_background(),
            operation: ctx.operation.clone(),
            started: AtomicBool::new(false),
            available: AtomicBool::new(true),
            changed: Notify::new(),
            single: Some(SingleNodeDispatch {
                node_id: node.node_id.clone(),
                attempt_id,
                operation_id,
            }),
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
        ) {
            return Ok(());
        }
        let run_id = result["run_id"]
            .as_str()
            .context("workflow commit omitted run ID")?;
        let execution = self
            .inner
            .runs
            .lock()
            .map_err(|_| anyhow::anyhow!("workflow owner poisoned"))?
            .get(run_id)
            .cloned();
        let Some(execution) = execution else {
            return Ok(());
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
        let single = method == "run_workflow_node";
        tokio::spawn(async move {
            let result = if single {
                runner.execute_single_node(&runtime, &execution).await
            } else {
                runner.execute_run(&runtime, &execution).await
            };
            if let Err(error) = result {
                execution.available.store(false, Ordering::Release);
                execution.changed.notify_one();
                tracing::error!(run_id = %id, %error, "workflow run stopped with retained durable phase; never auto-replay");
            }
            runner
                .inner
                .runs
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .remove(&id);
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
        tokio::spawn(async move {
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
        let owned = self.run_owned(&run.run_id);
        let pending = pending_checkpoint_count(ctx, &run.run_id)?;
        let summary = run_summary(&run, pending, owned);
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
                let owned = self.run_owned(&run.run_id);
                let pending = pending_checkpoint_count(ctx, &run.run_id)?;
                runs.push(run_summary(&run, pending, owned));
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
        let writer = ctx
            .runtime
            .core()
            .orchestration_writer(ctx.operation, DOMAIN, &format!("run:{}", run.run_id))
            .map_err(RuntimeError::before_effect)?;
        let previous_revision = run.revision;
        let mut candidate = run.clone();
        candidate.status = next;
        candidate.revision = candidate.revision.checked_add(1).ok_or_else(|| {
            RuntimeError::before_effect(anyhow::anyhow!("run revision exhausted"))
        })?;
        candidate.updated_at = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Nanos, true);
        if let Some(reason) = next_reason {
            candidate.reason = Some(reason);
        }
        let ready_nodes = compute_ready_nodes(&candidate);
    candidate.ready_nodes = ready_nodes;
        let value = serde_json::to_value(&candidate)?;
        ctx.runtime
            .core()
            .orchestration_cas(&writer, Some(previous_revision), value)
            .map_err(RuntimeError::before_effect)?;
        *run = candidate;
        let cozo_scope = orchestration_scope(ctx.caller);
        if let Ok(store) = cozo(ctx.runtime) {
            if let Err(error) = mirror_run(&store, &cozo_scope, &run) {
                tracing::warn!(run_id = %run.run_id, %error, "workflow control Cozo mirror failed");
            }
            let status_text = enum_text(&run.status).unwrap_or_else(|_| "unknown".into());
            let detail = WorkflowActivityDetail {
                reason: run.reason.clone(),
                outcome: Some(status_text.clone()),
                ..WorkflowActivityDetail::default()
            };
            if let Err(error) = append_activity(
                &store,
                &cozo_scope,
                &run.pins.workflow_id,
                &run.run_id,
                None,
                None,
                "run.control",
                &status_text,
                None,
                None,
                &detail,
                &run.updated_at,
            ) {
                tracing::warn!(run_id = %run.run_id, %error, "workflow control activity append failed");
            }
        }
        let pending = pending_checkpoint_count(ctx, &run.run_id)?;
        let summary = run_summary(&run, pending, true);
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
        let previous_revision = run.revision;
        let mut candidate = run.clone();
        candidate.status = next;
        if let Some(reason) = next_reason {
            candidate.reason = Some(reason);
        }
        candidate.revision = candidate.revision.checked_add(1).ok_or_else(|| {
            RuntimeError::before_effect(anyhow::anyhow!("run revision exhausted"))
        })?;
        candidate.updated_at = now_rfc3339();
        let ready_nodes = compute_ready_nodes(&candidate);
        candidate.ready_nodes = ready_nodes;
        let writer = ctx
            .runtime
            .core()
            .orchestration_writer(ctx.operation, DOMAIN, &format!("run:{}", candidate.run_id))
            .map_err(RuntimeError::before_effect)?;
        ctx.runtime
            .core()
            .orchestration_cas(
                &writer,
                Some(previous_revision),
                serde_json::to_value(&candidate)?,
            )
            .map_err(RuntimeError::before_effect)?;
        if let Err(error) = mirror_run(&store, &scope, &candidate) {
            tracing::warn!(run_id = %candidate.run_id, %error, "ownerless workflow control Cozo mirror failed");
        }
        let status_text = enum_text(&candidate.status).unwrap_or_else(|_| "unknown".into());
        let detail = WorkflowActivityDetail {
            reason: candidate.reason.clone(),
            outcome: Some(status_text.clone()),
            ..WorkflowActivityDetail::default()
        };
        let _ = append_activity(
            &store,
            &scope,
            &candidate.pins.workflow_id,
            &candidate.run_id,
            None,
            None,
            "run.control",
            &status_text,
            None,
            None,
            &detail,
            &candidate.updated_at,
        );
        let pending = pending_checkpoint_count(ctx, &candidate.run_id)?;
        let summary = run_summary(&candidate, pending, false);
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
                "checkpoint:",
                input.after.as_deref(),
                fetch,
            )
            .map_err(RuntimeError::before_effect)?;
        let truncated = rows.len() > limit || (limit == 256 && rows.len() == 256);
        let mut checkpoints = Vec::new();
        let mut next_after = None;
        for (key, _) in rows.into_iter().take(limit) {
            let checkpoint_id = key.strip_prefix("checkpoint:").unwrap_or(&key);
            if let Some(checkpoint) = sync_checkpoint_from_core(
                &store,
                ctx.runtime.core(),
                &scope,
                checkpoint_id,
            )
            .map_err(RuntimeError::before_effect)?
            {
                if checkpoint.status == og::CheckpointStatus::Pending {
                    checkpoints.push(checkpoint);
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
        if run.status.terminal() {
            return Err(RuntimeError::before_effect(anyhow::anyhow!(
                "checkpoint run is terminal"
            )));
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
        if og::pending_hash(&json!(&node.arguments))
            .map_err(|error| RuntimeError::before_effect(anyhow::anyhow!(error.to_string())))?
            != checkpoint.arguments_hash
        {
            return Err(RuntimeError::before_effect(anyhow::anyhow!(
                "checkpoint arguments changed since they were presented"
            )));
        }
        let head_key = format!("graph:{}", run.spec.workflow.workflow_id);
        if let Some(head) = core
            .orchestration_get(&state, DOMAIN, &head_key)
            .map_err(RuntimeError::before_effect)?
        {
            if head.value.get("disabled").and_then(Value::as_bool) == Some(true) {
                return Err(RuntimeError::before_effect(anyhow::anyhow!(
                    "workflow is disabled; checkpoint resume cannot dispatch future work"
                )));
            }
        }
        let cancelled = matches!(
            &input.decision,
            og::CheckpointDecision::Cancel | og::CheckpointDecision::Reject
        );
        if self.inner.shutting_down.load(Ordering::Acquire) {
            return Err(RuntimeError::before_effect(anyhow::anyhow!(
                "workflow controller is shutting down; checkpoint consumption refused"
            )));
        }
        let shared_store = cozo(ctx.runtime).map_err(RuntimeError::before_effect)?;
        let shared_slot = if cancelled {
            SlotGuard::none()
        } else {
            SlotGuard::acquire(
                shared_store.clone(),
                "agent",
                run.run_id.clone(),
                RUN_AGENT_SLOT_TTL_SECONDS,
            )
            .map_err(RuntimeError::before_effect)?
        };
        let execution_slot = if cancelled {
            None
        } else {
            Some(
                self.inner
                    .slots
                    .clone()
                    .try_acquire_owned()
                    .map_err(|_| {
                        RuntimeError::before_effect(anyhow::anyhow!(
                            "workflow execution capacity exhausted before checkpoint consumption"
                        ))
                    })?,
            )
        };
        let cp_writer = core
            .orchestration_writer(ctx.operation, DOMAIN, &checkpoint_key)
            .map_err(RuntimeError::before_effect)?;
        let mut consumed = checkpoint.clone();
        consumed.revision = consumed.revision.checked_add(1).ok_or_else(|| {
            RuntimeError::before_effect(anyhow::anyhow!("checkpoint revision exhausted"))
        })?;
        consumed.status = if cancelled {
            og::CheckpointStatus::Cancelled
        } else {
            og::CheckpointStatus::Consumed
        };
        consumed.consumed_at = Some(
            chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Nanos, true),
        );
        consumed.consumed_decision = Some(input.decision.clone());
        ctx.runtime
            .core()
            .orchestration_cas(
                &cp_writer,
                Some(checkpoint.revision),
                serde_json::to_value(&consumed)?,
            )
            .map_err(RuntimeError::before_effect)?;
        let cozo_scope = orchestration_scope(ctx.caller);
        if let Ok(store) = cozo(ctx.runtime) {
            let checkpoint_updated = consumed.consumed_at.clone().unwrap_or_else(now_rfc3339);
            if let Err(error) = mirror_checkpoint(
                &store,
                &cozo_scope,
                &run.spec.workflow.workflow_id,
                &consumed,
                &checkpoint_updated,
            ) {
                tracing::warn!(checkpoint_id = %consumed.checkpoint_id, %error, "workflow checkpoint Cozo mirror failed");
            }
        }
        let previous_revision = run.revision;
        run.revision = run.revision.checked_add(1).ok_or_else(|| {
            RuntimeError::before_effect(anyhow::anyhow!("run revision exhausted"))
        })?;
        run.updated_at = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Nanos, true);
        if cancelled {
            run.status = og::WorkflowRunStatus::Cancelled;
            run.reason = Some("checkpoint cancelled by verified approver".into());
            for task in &mut run.tasks {
                if task.task_id == checkpoint.task_id {
                    task.status = og::TaskStatus::Skipped;
                    task.reason = Some("checkpoint cancelled".into());
                }
            }
            let ready_nodes = compute_ready_nodes(&run);
            run.ready_nodes = ready_nodes;
            let writer = core
                .orchestration_writer(ctx.operation, DOMAIN, &run_key)
                .map_err(RuntimeError::before_effect)?;
            core.orchestration_cas(
                &writer,
                Some(previous_revision),
                serde_json::to_value(&run)?,
            )
            .map_err(RuntimeError::before_effect)?;
            if let Ok(store) = cozo(ctx.runtime) {
                if let Err(error) = mirror_run(&store, &cozo_scope, &run) {
                    tracing::warn!(run_id = %run.run_id, %error, "cancelled checkpoint run mirror failed");
                }
                let detail = WorkflowActivityDetail {
                    checkpoint_id: Some(consumed.checkpoint_id.clone()),
                    outcome: Some("cancelled".into()),
                    reason: run.reason.clone(),
                    ..WorkflowActivityDetail::default()
                };
                if let Err(error) = append_activity(
                    &store,
                    &cozo_scope,
                    &run.pins.workflow_id,
                    &run.run_id,
                    Some(&checkpoint.task_id),
                    Some(&checkpoint.node_id),
                    "checkpoint.cancelled",
                    "cancelled",
                    None,
                    None,
                    &detail,
                    &run.updated_at,
                ) {
                    tracing::warn!(run_id = %run.run_id, %error, "checkpoint cancel activity failed");
                }
            }
            return Ok(super::outcome(
                serde_json::to_value(run_summary(&run, 0, false))?,
                BackendStateUpdate::Unchanged,
                super::private_scope(ctx),
            ));
        }
        if let og::CheckpointDecision::Input { value } = &input.decision {
            run.checkpoint_inputs
                .insert(checkpoint.node_id.clone(), value.clone());
        }
        let task = run
            .tasks
            .iter_mut()
            .find(|task| task.task_id == checkpoint.task_id)
            .ok_or_else(|| {
                RuntimeError::before_effect(anyhow::anyhow!("checkpoint task disappeared"))
            })?;
        task.status = og::TaskStatus::Ready;
        task.reason = None;
        if run.spec.lead_selection_required {
            run.status = og::WorkflowRunStatus::NeedsReview;
            run.reason =
                Some("checkpoint consumed; ready nodes await run_workflow_node".into());
        } else {
            run.status = og::WorkflowRunStatus::Queued;
            run.reason = None;
        }
        let ready_nodes = compute_ready_nodes(&run);
        run.ready_nodes = ready_nodes;
        let writer = core
            .orchestration_writer(ctx.operation, DOMAIN, &run_key)
            .map_err(RuntimeError::before_effect)?;
        core.orchestration_cas(
            &writer,
            Some(previous_revision),
            serde_json::to_value(&run)?,
        )
        .map_err(RuntimeError::before_effect)?;
        if let Ok(store) = cozo(ctx.runtime) {
            if let Err(error) = mirror_run(&store, &cozo_scope, &run) {
                tracing::warn!(run_id = %run.run_id, %error, "resumed checkpoint run mirror failed");
            }
            let detail = WorkflowActivityDetail {
                checkpoint_id: Some(consumed.checkpoint_id.clone()),
                outcome: Some("consumed".into()),
                ..WorkflowActivityDetail::default()
            };
            if let Err(error) = append_activity(
                &store,
                &cozo_scope,
                &run.pins.workflow_id,
                &run.run_id,
                Some(&checkpoint.task_id),
                Some(&checkpoint.node_id),
                "checkpoint.consumed",
                "consumed",
                None,
                None,
                &detail,
                &run.updated_at,
            ) {
                tracing::warn!(run_id = %run.run_id, %error, "checkpoint consume activity failed");
            }
        }
        if run.spec.lead_selection_required {
            drop(shared_slot);
            let pending = pending_checkpoint_count(ctx, &run.run_id)?;
            let summary = run_summary(&run, pending, true);
            return Ok(super::outcome(
                serde_json::to_value(summary)?,
                BackendStateUpdate::Unchanged,
                super::private_scope(ctx),
            ));
        }
        let execution = Arc::new(RunExecution {
            run: Mutex::new(run.clone()),
            caller: ctx.caller.for_background(),
            operation: ctx.operation.clone(),
            started: AtomicBool::new(false),
            available: AtomicBool::new(true),
            changed: Notify::new(),
            single: None,
            _slot: execution_slot.ok_or_else(|| {
                RuntimeError::before_effect(anyhow::anyhow!(
                    "workflow execution capacity unavailable after checkpoint consumption"
                ))
            })?,
            _shared_slot: shared_slot,
        });
        let pending = pending_checkpoint_count(ctx, &run.run_id)?;
        let summary = run_summary(&run, pending, true);
        self.inner
            .runs
            .lock()
            .map_err(|_| anyhow::anyhow!("workflow owner poisoned after durable admission"))?
            .insert(run.run_id.clone(), execution);
        let mut outcome = super::outcome(
            serde_json::to_value(summary)?,
            BackendStateUpdate::Unchanged,
            super::private_scope(ctx),
        );
        outcome.guard = Some(Box::new(RunAdmissionGuard {
            owner: self.inner.clone(),
            id: run.run_id,
        }));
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
        loop {
            ensure!(
                execution.available.load(Ordering::Acquire),
                "workflow run durable owner unavailable"
            );
            if self.inner.shutting_down.load(Ordering::Acquire) {
                let mut run = execution.run.lock().await;
                if !run.status.terminal() {
                    let mut candidate = run.clone();
                    candidate.status = og::WorkflowRunStatus::Paused;
                    candidate.reason = Some(
                        "workflow controller shutdown drain; retained for explicit continuation"
                            .into(),
                    );
                    candidate.revision = candidate
                        .revision
                        .checked_add(1)
                        .context("run revision exhausted")?;
                    candidate.updated_at = now_rfc3339();
                    persist_run(runtime, execution, &mut run, candidate, true).await?;
                }
                return Ok(());
            }
            let notified = execution.changed.notified();
            let action = {
                let mut run = execution.run.lock().await;
                if run.status.terminal() {
                    return Ok(());
                }
                match run.status {
                    og::WorkflowRunStatus::Paused => None,
                    og::WorkflowRunStatus::PauseRequested => {
                        let mut candidate = run.clone();
                        candidate.status = og::WorkflowRunStatus::Paused;
                        candidate.revision = candidate.revision.checked_add(1).ok_or_else(|| {
                            anyhow::anyhow!("run revision exhausted")
                        })?;
                        candidate.updated_at = chrono::Utc::now()
                            .to_rfc3339_opts(chrono::SecondsFormat::Nanos, true);
                        persist_run(runtime, execution, &mut run, candidate, true).await?;
                        None
                    }
                    og::WorkflowRunStatus::CancelRequested => {
                        let mut candidate = run.clone();
                        candidate.status = og::WorkflowRunStatus::Cancelled;
                        candidate.reason = Some(
                            "cancelled after in-flight work settled; effects are not undone".into(),
                        );
                        candidate.revision = candidate.revision.checked_add(1).ok_or_else(|| {
                            anyhow::anyhow!("run revision exhausted")
                        })?;
                        candidate.updated_at = chrono::Utc::now()
                            .to_rfc3339_opts(chrono::SecondsFormat::Nanos, true);
                        persist_run(runtime, execution, &mut run, candidate, true).await?;
                        return Ok(());
                    }
                    og::WorkflowRunStatus::NeedsReview => None,
                    _ => select_next(runtime, execution, &mut run).await?,
                }
            };
            match action {
                Some(node_id) => {
                    let _worker = self
                        .inner
                        .workers
                        .acquire()
                        .await
                        .context("workflow worker pool closed")?;
                    self.execute_node(runtime, execution, &node_id).await?;
                }
                None => {
                    let status = execution.run.lock().await.status;
                    if status == og::WorkflowRunStatus::Paused {
                        notified.await;
                        continue;
                    }
                    if status == og::WorkflowRunStatus::NeedsReview {
                        return Ok(());
                    }
                    let mut run = execution.run.lock().await;
                    if run.status.terminal() {
                        return Ok(());
                    }
                    finalize_run(runtime, execution, &mut run).await?;
                    return Ok(());
                }
            }
        }
    }

    async fn execute_node(
        &self,
        runtime: &Runtime,
        execution: &Arc<RunExecution>,
        node_id: &str,
    ) -> Result<()> {
        let (node, args) = {
            let mut run = execution.run.lock().await;
            let mut node = run
                .spec
                .workflow
                .nodes
                .iter()
                .find(|node| node.node_id == node_id)
                .cloned()
                .context("ready node disappeared")?;
            if let Some(value) = run.checkpoint_inputs.get(node_id) {
                if let Some(og::CheckpointRequirement::Input { input_port, .. }) =
                    &node.checkpoint
                {
                    node.arguments.insert(input_port.clone(), value.clone());
                }
            }
            let args = og::resolve_arguments(&run.spec.workflow, &node, &run.results)?;
            (node, args)
        };
        let agent_label = match &node.binding {
            og::ObjectBinding::AgentRecord { agent_id, .. } => Some(agent_id.clone()),
            _ => None,
        };
        let binding = node.binding.clone();
        match binding {
            og::ObjectBinding::ReadProperty {
                property,
                read_capability,
            } => {
                if let Err(error) = runtime
                    .require_capability(&execution.caller, &read_capability)
                    .await
                {
                    let mut run = execution.run.lock().await;
                    let mut candidate = run.clone();
                    let task = candidate
                        .tasks
                        .iter_mut()
                        .find(|task| task.node_id == node_id)
                        .context("task disappeared")?;
                    task.status = og::TaskStatus::Denied;
                    task.reason = Some(bounded(error.message(), 512));
                    candidate.status = og::WorkflowRunStatus::Failed;
                    candidate.reason = Some("read capability denied".into());
                    candidate.revision = candidate.revision.checked_add(1).context("revision overflow")?;
                    candidate.updated_at =
                        chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Nanos, true);
                    persist_run(runtime, execution, &mut run, candidate, true).await?;
                    let cozo_scope = orchestration_scope(&execution.caller);
                    if let Some(task) = run.tasks.iter().find(|task| task.node_id == node_id) {
                        let detail = WorkflowActivityDetail {
                            task_status: Some("denied".into()),
                            outcome: Some("denied".into()),
                            reason: task.reason.clone(),
                            ..WorkflowActivityDetail::default()
                        };
                        append_activity_logged(
                            runtime,
                            &cozo_scope,
                            &run.pins.workflow_id,
                            &run.run_id,
                            Some(&task.task_id),
                            Some(node_id),
                            "node.outcome",
                            "denied",
                            None,
                            None,
                            &detail,
                        );
                    }
                    return Ok(());
                }
                let scope = state_scope(&execution.caller);
                let snapshot = runtime
                    .core()
                    .committed_snapshot(&scope, &node.plugin_id, &node.object_path)?;
                let mut run = execution.run.lock().await;
                let mut candidate = run.clone();
                let task = candidate
                    .tasks
                    .iter_mut()
                    .find(|task| task.node_id == node_id)
                    .context("task disappeared")?;
                let mut observation_revision = None;
                match snapshot {
                    Some(snapshot) => {
                        observation_revision = Some(snapshot.event_id);
                        let value = snapshot
                            .state
                            .get(property.as_str())
                            .cloned()
                            .unwrap_or(Value::Null);
                        if let Err(error) = og::validate_node_output(&node, &value) {
                            task.status = og::TaskStatus::NeedsReview;
                            task.reason = Some(error.to_string());
                            candidate.status = og::WorkflowRunStatus::NeedsReview;
                            candidate.reason = Some("property read output violated pinned contract".into());
                        } else {
                            task.status = og::TaskStatus::Succeeded;
                            task.result = Some(value.clone());
                            task.reason =
                                Some(format!("observation_revision:{}", snapshot.event_id));
                            candidate.results.insert(node_id.to_owned(), value);
                        }
                    }
                    None => {
                        task.status = og::TaskStatus::FailedBeforeEffect;
                        task.reason = Some("canonical committed object is unavailable".into());
                    }
                }
                candidate.revision = candidate.revision.checked_add(1).context("revision overflow")?;
                candidate.updated_at =
                    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Nanos, true);
                persist_run(runtime, execution, &mut run, candidate, true).await?;
                let cozo_scope = orchestration_scope(&execution.caller);
                if let Some(task) = run.tasks.iter().find(|task| task.node_id == node_id) {
                    let status_text =
                        enum_text(&task.status).unwrap_or_else(|_| "unknown".into());
                    let detail = WorkflowActivityDetail {
                        task_status: Some(status_text.clone()),
                        observation_revision,
                        reason: task.reason.clone(),
                        outcome: Some(status_text.clone()),
                        ..WorkflowActivityDetail::default()
                    };
                    append_activity_logged(
                        runtime,
                        &cozo_scope,
                        &run.pins.workflow_id,
                        &run.run_id,
                        Some(&task.task_id),
                        Some(node_id),
                        "node.outcome",
                        &status_text,
                        None,
                        None,
                        &detail,
                    );
                }
                Ok(())
            }
            og::ObjectBinding::Operation { method, .. }
            | og::ObjectBinding::AgentRecord { method, .. } => {
                let resolved_args = args;
                // Durable lease + operation ID are committed before dispatch.
                let operation_id = Uuid::new_v4();
                let attempt_id = Uuid::new_v4().to_string();
                let now = chrono::Utc::now();
                let deadline = (now + chrono::Duration::seconds(STEP_TIMEOUT_SECS as i64))
                    .to_rfc3339_opts(chrono::SecondsFormat::Nanos, true);
                let fence;
                let mut attempt_task_id = String::new();
                {
                    let mut run = execution.run.lock().await;
                    fence = run.revision.checked_add(1).context("lease fence overflow")?;
                    let mut candidate = run.clone();
                    let task = candidate
                        .tasks
                        .iter_mut()
                        .find(|task| task.node_id == node_id)
                        .context("task disappeared")?;
                    attempt_task_id = task.task_id.clone();
                    task.status = og::TaskStatus::Running;
                    task.reason = None;
                    task.attempts.push(og::TaskAttempt {
                        attempt_id: attempt_id.clone(),
                        run_id: candidate.run_id.clone(),
                        task_id: task.task_id.clone(),
                        operation_id: Some(operation_id.to_string()),
                        lease: og::Lease {
                            owner_epoch: self.inner.epoch.clone(),
                            fence,
                            deadline: deadline.clone(),
                        },
                        status: og::TaskStatus::Running,
                        started_at: now.to_rfc3339_opts(chrono::SecondsFormat::Nanos, true),
                        finished_at: None,
                        receipt: None,
                        reason: None,
                    });
                    candidate.status = og::WorkflowRunStatus::Running;
                    candidate.revision = fence;
                    candidate.updated_at =
                        now.to_rfc3339_opts(chrono::SecondsFormat::Nanos, true);
                    persist_run(runtime, execution, &mut run, candidate, true).await?;
                }
                let cozo_scope = orchestration_scope(&execution.caller);
                {
                    let op_text = operation_id.to_string();
                    let detail = WorkflowActivityDetail {
                        attempt_id: Some(attempt_id.clone()),
                        lease_fence: Some(fence),
                        lease_deadline: Some(deadline.clone()),
                        task_status: Some("running".into()),
                        outcome: Some("leased".into()),
                        ..WorkflowActivityDetail::default()
                    };
                    let workflow_id = execution.run.lock().await.pins.workflow_id.clone();
                    let run_id = execution.run.lock().await.run_id.clone();
                    append_activity_logged(
                        runtime,
                        &cozo_scope,
                        &workflow_id,
                        &run_id,
                        Some(&attempt_task_id),
                        Some(node_id),
                        "node.lease",
                        "leased",
                        Some(&op_text),
                        None,
                        &detail,
                    );
                }
                let _model_slot = if node_requires_model_slot(
                    &node.plugin_id,
                    &method,
                    agent_label.as_ref(),
                ) {
                    let owner = operation_id.to_string();
                    let acquired = cozo(runtime)
                        .map_err(|error| error.to_string())
                        .and_then(|store| {
                            SlotGuard::acquire(
                                store,
                                "model",
                                owner.clone(),
                                MODEL_SLOT_TTL_SECONDS,
                            )
                            .map_err(|error| error.to_string())
                        });
                    match acquired {
                        Ok(guard) => Some(guard),
                        Err(error) => {
                            let mut run = execution.run.lock().await;
                            let mut candidate = run.clone();
                            let task = candidate
                                .tasks
                                .iter_mut()
                                .find(|task| task.node_id == node_id)
                                .context("task disappeared")?;
                            let reason = format!(
                                "model slot unavailable: {}",
                                bounded(&error, 256)
                            );
                            task.status = og::TaskStatus::NeedsReview;
                            task.reason = Some(reason.clone());
                            if let Some(attempt) = task
                                .attempts
                                .iter_mut()
                                .find(|attempt| attempt.attempt_id == attempt_id)
                            {
                                attempt.status = og::TaskStatus::NeedsReview;
                                attempt.reason = Some(reason.clone());
                                attempt.finished_at = Some(now_rfc3339());
                            }
                            let (status, run_reason) = single_node_run_status(&candidate);
                            candidate.status = status;
                            candidate.reason = run_reason;
                            candidate.revision = candidate
                                .revision
                                .checked_add(1)
                                .context("revision overflow")?;
                            candidate.updated_at = now_rfc3339();
                            persist_run(runtime, execution, &mut run, candidate, true).await?;
                            let detail = WorkflowActivityDetail {
                                attempt_id: Some(attempt_id.clone()),
                                task_status: Some("needs_review".into()),
                                outcome: Some("needs_review".into()),
                                reason: Some(reason),
                                ..WorkflowActivityDetail::default()
                            };
                            let workflow_id =
                                execution.run.lock().await.pins.workflow_id.clone();
                            let run_id = execution.run.lock().await.run_id.clone();
                            append_activity_logged(
                                runtime,
                                &cozo_scope,
                                &workflow_id,
                                &run_id,
                                Some(&attempt_task_id),
                                Some(node_id),
                                "node.error",
                                "needs_review",
                                Some(&owner),
                                None,
                                &detail,
                            );
                            return Ok(());
                        }
                    }
                } else {
                    None
                };
                let attribution = {
                    let run = execution.run.lock().await;
                    attribution_for(
                        &execution.caller,
                        "workflow-object-graph",
                        &run.run_id,
                        node_id,
                        &attempt_id,
                        &run.run_id,
                        agent_label
                            .clone()
                            .or_else(|| origin_lookup(&run.spec.lead_agent)),
                    )
                };
                let call = workflow_checkpoint(
                    &execution.caller,
                    &node.plugin_id,
                    &method,
                    &resolved_args,
                    attribution,
                )?;
                {
                    let op_text = operation_id.to_string();
                    let detail = WorkflowActivityDetail {
                        attempt_id: Some(attempt_id.clone()),
                        task_status: Some("running".into()),
                        outcome: Some("dispatched".into()),
                        ..WorkflowActivityDetail::default()
                    };
                    let workflow_id = execution.run.lock().await.pins.workflow_id.clone();
                    let run_id = execution.run.lock().await.run_id.clone();
                    append_activity_logged(
                        runtime,
                        &cozo_scope,
                        &workflow_id,
                        &run_id,
                        Some(&attempt_task_id),
                        Some(node_id),
                        "node.dispatch",
                        "dispatched",
                        Some(&op_text),
                        None,
                        &detail,
                    );
                }
                let outcome = tokio::time::timeout(
                    Duration::from_secs(STEP_TIMEOUT_SECS),
                    runtime.invoke_fuse_with_checkpoint(
                        &execution.caller,
                        &node.plugin_id,
                        &method,
                        resolved_args,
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
                    .find(|task| task.node_id == node_id)
                    .context("task disappeared")?;
                let attempt = task
                    .attempts
                    .iter_mut()
                    .find(|attempt| attempt.attempt_id == attempt_id)
                    .context("attempt disappeared")?;
                let finished = chrono::Utc::now()
                    .to_rfc3339_opts(chrono::SecondsFormat::Nanos, true);
                let (task_status, reason, receipt, result_value) = match outcome {
                    Ok(Ok(runtime_result)) => {
                        let receipt = receipt_ref(&node.plugin_id, &method, &runtime_result);
                        match method_domain_success(&runtime_result.result) {
                            Ok(true) => {
                                let output_ok =
                                    og::validate_node_output(&node, &runtime_result.result);
                                match output_ok {
                                    Ok(()) => (
                                        og::TaskStatus::Succeeded,
                                        None,
                                        Some(receipt),
                                        Some(runtime_result.result.clone()),
                                    ),
                                    Err(error) => (
                                        og::TaskStatus::NeedsReview,
                                        Some(format!(
                                            "method completed but output contract violated: {error}"
                                        )),
                                        Some(receipt),
                                        None,
                                    ),
                                }
                            }
                            Ok(false) => (
                                og::TaskStatus::DomainFailed,
                                Some("method completed with domain failure; effects are not undone".into()),
                                Some(receipt),
                                None,
                            ),
                            Err(error) => (
                                og::TaskStatus::NeedsReview,
                                Some(error),
                                Some(receipt),
                                None,
                            ),
                        }
                    }
                    Ok(Err(error)) => {
                        let status = if error.outcome_unknown() {
                            og::TaskStatus::OutcomeUnknown
                        } else if error.is_denied() {
                            og::TaskStatus::Denied
                        } else if error.is_review() {
                            og::TaskStatus::NeedsReview
                        } else if error.failed_before_effect() {
                            og::TaskStatus::FailedBeforeEffect
                        } else {
                            og::TaskStatus::FailedBeforeEffect
                        };
                        (status, Some(bounded(error.message(), 512)), None, None)
                    }
                    Err(_) => (
                        og::TaskStatus::OutcomeUnknown,
                        Some("node deadline exceeded; operation retained for reconciliation, no retry".into()),
                        None,
                        None,
                    ),
                };
                let receipt_for_activity = receipt.clone();
                let reason_for_activity = reason.clone();
                attempt.status = task_status;
                attempt.finished_at = Some(finished.clone());
                attempt.receipt = receipt;
                attempt.reason = reason.clone();
                task.status = task_status;
                task.reason = reason.clone();
                match task_status {
                    og::TaskStatus::OutcomeUnknown => {
                        candidate.status = og::WorkflowRunStatus::OutcomeUnknown;
                        candidate.reason = reason;
                    }
                    og::TaskStatus::NeedsReview => {
                        candidate.status = og::WorkflowRunStatus::NeedsReview;
                        candidate.reason = reason;
                    }
                    _ => {}
                }
                if let Some(value) = result_value {
                    if task_status == og::TaskStatus::Succeeded {
                        candidate.results.insert(node_id.to_owned(), value.clone());
                    }
                    task.result = Some(value);
                }
                candidate.revision = candidate.revision.checked_add(1).context("revision overflow")?;
                candidate.updated_at = finished.clone();
                let status_text =
                    enum_text(&task_status).unwrap_or_else(|_| "unknown".into());
                let workflow_id = candidate.pins.workflow_id.clone();
                let run_id = candidate.run_id.clone();
                let op_text = operation_id.to_string();
                persist_run(runtime, execution, &mut run, candidate, true).await?;
                if let Some(receipt) = &receipt_for_activity {
                    let detail = WorkflowActivityDetail {
                        attempt_id: Some(attempt_id.clone()),
                        task_status: Some(status_text.clone()),
                        outcome: Some("receipt_completed".into()),
                        reason: reason_for_activity.clone(),
                        ..WorkflowActivityDetail::default()
                    };
                    append_activity_logged(
                        runtime,
                        &cozo_scope,
                        &workflow_id,
                        &run_id,
                        Some(&attempt_task_id),
                        Some(node_id),
                        "node.receipt",
                        "receipt_completed",
                        Some(&op_text),
                        Some(receipt),
                        &detail,
                    );
                }
                {
                    let detail = WorkflowActivityDetail {
                        attempt_id: Some(attempt_id.clone()),
                        task_status: Some(status_text.clone()),
                        outcome: Some(status_text.clone()),
                        reason: reason_for_activity.clone(),
                        ..WorkflowActivityDetail::default()
                    };
                    append_activity_logged(
                        runtime,
                        &cozo_scope,
                        &workflow_id,
                        &run_id,
                        Some(&attempt_task_id),
                        Some(node_id),
                        "node.outcome",
                        &status_text,
                        Some(&op_text),
                        receipt_for_activity.as_ref(),
                        &detail,
                    );
                }
                if task_status != og::TaskStatus::Succeeded {
                    if let Some(reason) = &reason_for_activity {
                        let detail = WorkflowActivityDetail {
                            attempt_id: Some(attempt_id.clone()),
                            task_status: Some(status_text.clone()),
                            outcome: Some(status_text.clone()),
                            reason: Some(reason.clone()),
                            ..WorkflowActivityDetail::default()
                        };
                        append_activity_logged(
                            runtime,
                            &cozo_scope,
                            &workflow_id,
                            &run_id,
                            Some(&attempt_task_id),
                            Some(node_id),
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
    }

    async fn execute_single_node(
        &self,
        runtime: &Runtime,
        execution: &Arc<RunExecution>,
    ) -> Result<()> {
        let dispatch = execution
            .single
            .clone()
            .context("single node dispatch missing")?;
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
            let task = run
                .tasks
                .iter()
                .find(|task| task.node_id == dispatch.node_id)
                .cloned()
                .context("single node task disappeared")?;
            let mut resolved_node = node.clone();
            if let Some(value) = run.checkpoint_inputs.get(&dispatch.node_id) {
                if let Some(og::CheckpointRequirement::Input { input_port, .. }) =
                    &resolved_node.checkpoint
                {
                    resolved_node
                        .arguments
                        .insert(input_port.clone(), value.clone());
                }
            }
            let args = og::resolve_arguments(&run.spec.workflow, &resolved_node, &run.results)?;
            let agent_label = match &node.binding {
                og::ObjectBinding::AgentRecord { agent_id, .. } => Some(agent_id.clone()),
                _ => None,
            };
            let lead = agent_label.or_else(|| origin_lookup(&run.spec.lead_agent));
            (
                node,
                run.run_id.clone(),
                run.pins.workflow_id.clone(),
                if run.spec.root_id.is_empty() {
                    run.run_id.clone()
                } else {
                    run.spec.root_id.clone()
                },
                task.task_id,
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
            let denied = runtime
                .require_capability(&execution.caller, &read_capability)
                .await
                .err()
                .map(|error| bounded(error.message(), 512));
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
            let (status, reason) = single_node_run_status(&candidate);
            candidate.status = status;
            candidate.reason = reason;
            candidate.revision = candidate
                .revision
                .checked_add(1)
                .context("revision overflow")?;
            candidate.updated_at = finished;
            let ready_nodes = compute_ready_nodes(&candidate);
            candidate.ready_nodes = ready_nodes;
            let status_text = enum_text(&candidate.status).unwrap_or_else(|_| "unknown".into());
            persist_run(runtime, execution, &mut run, candidate, true).await?;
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
        let is_agent_node = matches!(
            node.binding,
            og::ObjectBinding::AgentRecord { .. }
        ) || node_requires_model_slot(&node.plugin_id, &method, None);
        let _model_slot = if is_agent_node {
            let owner = operation_id.to_string();
            let acquired = cozo(runtime)
                .map_err(|error| error.to_string())
                .and_then(|store| {
                    SlotGuard::acquire(
                        store,
                        "model",
                        owner.clone(),
                        MODEL_SLOT_TTL_SECONDS,
                    )
                    .map_err(|error| error.to_string())
                });
            match acquired {
                Ok(guard) => Some(guard),
                Err(error) => {
                    let mut run = execution.run.lock().await;
                    ensure!(
                        execution.available.load(Ordering::Acquire),
                        "workflow run ownership lost"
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
                    let reason = format!("model slot unavailable: {}", bounded(&error, 256));
                    task.status = og::TaskStatus::FailedBeforeEffect;
                    task.reason = Some(reason.clone());
                    attempt.status = og::TaskStatus::FailedBeforeEffect;
                    attempt.reason = Some(reason.clone());
                    attempt.finished_at = Some(now_rfc3339());
                    let (status, run_reason) = single_node_run_status(&candidate);
                    candidate.status = status;
                    candidate.reason = run_reason;
                    candidate.revision = candidate
                        .revision
                        .checked_add(1)
                        .context("revision overflow")?;
                    candidate.updated_at = now_rfc3339();
                    let ready_nodes = compute_ready_nodes(&candidate);
                    candidate.ready_nodes = ready_nodes;
                    persist_run(runtime, execution, &mut run, candidate, true).await?;
                    let detail = WorkflowActivityDetail {
                        attempt_id: Some(dispatch.attempt_id.clone()),
                        task_status: Some("failed_before_effect".into()),
                        outcome: Some("failed_before_effect".into()),
                        reason: Some(reason),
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
                        "failed_before_effect",
                        Some(&owner),
                        None,
                        &detail,
                    );
                    return Ok(());
                }
            }
        } else {
            None
        };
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
                match method_domain_success(&runtime_result.result) {
                    Ok(true) => match og::validate_node_output(&node, &runtime_result.result) {
                        Ok(()) => (
                            og::TaskStatus::Succeeded,
                            None,
                            Some(receipt),
                            Some(runtime_result.result.clone()),
                        ),
                        Err(error) => (
                            og::TaskStatus::NeedsReview,
                            Some(format!(
                                "method completed but output contract violated: {error}"
                            )),
                            Some(receipt),
                            None,
                        ),
                    },
                    Ok(false) => (
                        og::TaskStatus::DomainFailed,
                        Some("method completed with domain failure; effects are not undone".into()),
                        Some(receipt),
                        None,
                    ),
                    Err(error) => (
                        og::TaskStatus::NeedsReview,
                        Some(error),
                        Some(receipt),
                        None,
                    ),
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
        attempt.status = task_status;
        attempt.finished_at = Some(finished.clone());
        attempt.receipt = receipt;
        attempt.reason = reason.clone();
        task.status = task_status;
        task.reason = reason.clone();
        if let Some(value) = result_value {
            if task_status == og::TaskStatus::Succeeded {
                candidate.results.insert(dispatch.node_id.clone(), value.clone());
            }
            task.result = Some(value);
        }
        drop(attempt);
        drop(task);
        let (status, run_reason) = single_node_run_status(&candidate);
        candidate.status = status;
        candidate.reason = run_reason;
        candidate.revision = candidate
            .revision
            .checked_add(1)
            .context("revision overflow")?;
        candidate.updated_at = finished;
        let ready_nodes = compute_ready_nodes(&candidate);
        candidate.ready_nodes = ready_nodes;
        let status_text = enum_text(&candidate.status).unwrap_or_else(|_| "unknown".into());
        let task_status_text =
            enum_text(&task_status).unwrap_or_else(|_| "unknown".into());
        persist_run(runtime, execution, &mut run, candidate, true).await?;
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
        if task_status != og::TaskStatus::Succeeded {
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

async fn persist_run(
    runtime: &Runtime,
    execution: &Arc<RunExecution>,
    current: &mut og::WorkflowRun,
    mut candidate: og::WorkflowRun,
    _in_flight_safe: bool,
) -> Result<()> {
    let ready_nodes = compute_ready_nodes(&candidate);
    candidate.ready_nodes = ready_nodes;
    let key = format!("run:{}", candidate.run_id);
    let writer = runtime
        .core()
        .orchestration_writer(&execution.operation, DOMAIN, &key)?;
    let value = serde_json::to_value(&candidate)?;
    if serde_json::to_vec(&value)?.len() > MAX_RUN_RECORD_BYTES {
        bail!("workflow run record exceeds capacity");
    }
    let previous = current.revision;
    // Core CAS is always revision-fenced; there is no weaker in-flight form.
    let result = runtime
        .core()
        .orchestration_cas(&writer, Some(previous), value);
    match result {
        Ok(_) => {
            let status_text =
                enum_text(&candidate.status).unwrap_or_else(|_| "unknown".into());
            let scope = orchestration_scope(&execution.caller);
            mirror_run_logged(runtime, &scope, &candidate);
            let detail = WorkflowActivityDetail {
                reason: candidate.reason.clone(),
                outcome: Some(status_text.clone()),
                ..WorkflowActivityDetail::default()
            };
            append_activity_logged(
                runtime,
                &scope,
                &candidate.pins.workflow_id,
                &candidate.run_id,
                None,
                None,
                "run.transition",
                &status_text,
                None,
                None,
                &detail,
            );
            *current = candidate;
            Ok(())
        }
        Err(error) => {
            execution.available.store(false, Ordering::Release);
            execution.changed.notify_one();
            Err(error)
        }
    }
}

/// Select the next ready node, mark satisfied conditions skipped, persist
/// checkpoint gates and terminal state. Returns Some(node_id) when a node is
/// ready, Some(None) when nothing more can run, None when paused.
async fn select_next(
    runtime: &Runtime,
    execution: &Arc<RunExecution>,
    run: &mut og::WorkflowRun,
) -> Result<Option<String>> {
    if run.status == og::WorkflowRunStatus::Paused {
        return Ok(None);
    }
    if run.status == og::WorkflowRunStatus::NeedsReview {
        // A pending checkpoint ends this execution; no process waits.
        if run.tasks.iter().all(|task| task.status.settled()) {
            return Ok(None);
        }
        return Ok(None);
    }
    let mut candidate = run.clone();
    let order = candidate.spec.workflow.topological_order.clone();
    let nodes: BTreeMap<String, og::ObjectNode> = candidate
        .spec
        .workflow
        .nodes
        .iter()
        .map(|node| (node.node_id.clone(), node.clone()))
        .collect();
    for node_id in order {
        let Some(task) = candidate
            .tasks
            .iter()
            .find(|task| task.node_id == node_id)
        else {
            continue;
        };
        if task.status != og::TaskStatus::PendingDependencies
            && task.status != og::TaskStatus::Ready
        {
            continue;
        }
        let expected_deps: Vec<&str> = candidate
            .spec
            .workflow
            .connections
            .iter()
            .filter(|edge| edge.to_node == node_id)
            .map(|edge| edge.from_node.as_str())
            .collect();
        let mut all_settled = true;
        let mut all_succeeded = true;
        let mut any_domain_failed = false;
        for dep in &expected_deps {
            let dep_status = candidate
                .tasks
                .iter()
                .find(|task| task.node_id == *dep)
                .map(|task| task.status)
                .unwrap_or(og::TaskStatus::PendingDependencies);
            if !dep_status.settled() {
                all_settled = false;
                break;
            }
            if dep_status != og::TaskStatus::Succeeded {
                all_succeeded = false;
            }
            if dep_status == og::TaskStatus::DomainFailed {
                any_domain_failed = true;
            }
        }
        if !all_settled {
            continue;
        }
        let node = nodes.get(&node_id).context("node missing")?;
        let condition = node.condition.unwrap_or(og::NodeCondition::AllSucceeded);
        let ready = match condition {
            og::NodeCondition::AllSucceeded => all_succeeded,
            og::NodeCondition::AnyDomainFailed => any_domain_failed,
            og::NodeCondition::AnySettled => true,
        };
        if !ready {
            let mut next = candidate.clone();
            let task = next
                .tasks
                .iter_mut()
                .find(|task| task.node_id == node_id)
                .context("task missing")?;
            task.status = og::TaskStatus::Skipped;
            task.reason = Some("closed typed condition not met".into());
            task.condition = Some(enum_text(&condition).unwrap_or_else(|_| "unknown".into()));
            next.revision = next.revision.checked_add(1).context("revision overflow")?;
            next.updated_at =
                chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Nanos, true);
            persist_run(runtime, execution, run, next, true).await?;
            let scope = orchestration_scope(&execution.caller);
            if let Some(task) = run.tasks.iter().find(|task| task.node_id == node_id) {
                let detail = WorkflowActivityDetail {
                    condition: Some(
                        enum_text(&condition).unwrap_or_else(|_| "unknown".into()),
                    ),
                    reason: task.reason.clone(),
                    outcome: Some("skipped".into()),
                    ..WorkflowActivityDetail::default()
                };
                append_activity_logged(
                    runtime,
                    &scope,
                    &run.pins.workflow_id,
                    &run.run_id,
                    Some(&task.task_id),
                    Some(node_id.as_str()),
                    "node.skipped",
                    "skipped",
                    None,
                    None,
                    &detail,
                );
            }
            candidate = run.clone();
            continue;
        }
        // Durable checkpoint gate: commit pending checkpoint and end call.
        if let Some(checkpoint) = &node.checkpoint {
            let task = candidate
                .tasks
                .iter()
                .find(|task| task.node_id == node_id)
                .cloned()
                .context("task missing")?;
            let needs_gate = match checkpoint {
                og::CheckpointRequirement::Approval { .. } => task.checkpoint_id.is_none(),
                og::CheckpointRequirement::Input { .. } => {
                    !candidate.checkpoint_inputs.contains_key(&node_id)
                }
            };
            if needs_gate {
                let checkpoint_id = Uuid::new_v4().to_string();
                let (kind, response_schema, approver_capability, preview) = match checkpoint {
                    og::CheckpointRequirement::Approval {
                        approver_capability,
                        preview,
                    } => (
                        og::CheckpointKind::Approval,
                        None,
                        approver_capability.clone(),
                        preview.clone(),
                    ),
                    og::CheckpointRequirement::Input {
                        approver_capability,
                        preview,
                        response_schema,
                        ..
                    } => (
                        og::CheckpointKind::Input,
                        Some(response_schema.clone()),
                        approver_capability.clone(),
                        preview.clone(),
                    ),
                };
                let prior_receipts = candidate
                    .tasks
                    .iter()
                    .flat_map(|task| task.attempts.iter())
                    .filter_map(|attempt| attempt.receipt.clone())
                    .collect();
                let pending = og::PendingCheckpoint {
                    checkpoint_id: checkpoint_id.clone(),
                    domain: DOMAIN.into(),
                    run_id: candidate.run_id.clone(),
                    task_id: task.task_id.clone(),
                    node_id: node_id.clone(),
                    revision: 1,
                    kind,
                    response_schema,
                    pending_plan_hash: og::pending_hash(&json!(
                        &candidate.spec.workflow.content_digest
                    ))?,
                    arguments_hash: og::pending_hash(&json!(&node.arguments))?,
                    requester_scope: candidate.spec.requestor.clone(),
                    executor_delegation_ref: None,
                    approver_capability,
                    prior_receipts,
                    preview,
                    status: og::CheckpointStatus::Pending,
                    created_at: chrono::Utc::now()
                        .to_rfc3339_opts(chrono::SecondsFormat::Nanos, true),
                    consumed_at: None,
                    consumed_decision: None,
                };
                let key = format!("checkpoint:{checkpoint_id}");
                let writer = runtime
                    .core()
                    .orchestration_writer(&execution.operation, DOMAIN, &key)?;
                runtime.core().orchestration_cas(
                    &writer,
                    None,
                    serde_json::to_value(&pending)?,
                )?;
                let scope = orchestration_scope(&execution.caller);
                if let Ok(store) = cozo(runtime) {
                    if let Err(error) = mirror_checkpoint(
                        &store,
                        &scope,
                        &candidate.pins.workflow_id,
                        &pending,
                        &pending.created_at,
                    ) {
                        tracing::warn!(checkpoint_id = %pending.checkpoint_id, %error, "pending checkpoint Cozo mirror failed");
                    }
                }
                let mut next = candidate.clone();
                let task = next
                    .tasks
                    .iter_mut()
                    .find(|task| task.node_id == node_id)
                    .context("task missing")?;
                task.status = og::TaskStatus::NeedsReview;
                task.checkpoint_id = Some(checkpoint_id.clone());
                task.reason = Some(format!("pending checkpoint {checkpoint_id}"));
                let checkpoint_task_id = task.task_id.clone();
                next.status = og::WorkflowRunStatus::NeedsReview;
                next.reason = Some(format!("pending checkpoint {checkpoint_id}"));
                next.revision = next.revision.checked_add(1).context("revision overflow")?;
                next.updated_at =
                    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Nanos, true);
                persist_run(runtime, execution, run, next, true).await?;
                let detail = WorkflowActivityDetail {
                    checkpoint_id: Some(checkpoint_id.clone()),
                    outcome: Some("needs_review".into()),
                    reason: Some(format!("pending checkpoint {checkpoint_id}")),
                    ..WorkflowActivityDetail::default()
                };
                append_activity_logged(
                    runtime,
                    &scope,
                    &run.pins.workflow_id,
                    &run.run_id,
                    Some(&checkpoint_task_id),
                    Some(&node_id),
                    "checkpoint.pending",
                    "needs_review",
                    None,
                    None,
                    &detail,
                );
                return Ok(None);
            }
        }
        return Ok(Some(node_id));
    }
    Ok(None)
}

async fn finalize_run(
    runtime: &Runtime,
    execution: &Arc<RunExecution>,
    run: &mut og::WorkflowRun,
) -> Result<()> {
    if run.status.terminal() {
        return Ok(());
    }
    let status = if run
        .tasks
        .iter()
        .any(|task| task.status == og::TaskStatus::OutcomeUnknown)
    {
        og::WorkflowRunStatus::OutcomeUnknown
    } else if run
        .tasks
        .iter()
        .any(|task| task.status == og::TaskStatus::NeedsReview)
    {
        og::WorkflowRunStatus::NeedsReview
    } else if run
        .tasks
        .iter()
        .all(|task| task.status == og::TaskStatus::Succeeded)
    {
        og::WorkflowRunStatus::Succeeded
    } else {
        og::WorkflowRunStatus::Failed
    };
    let mut candidate = run.clone();
    candidate.status = status;
    if let Some(task) = candidate
        .tasks
        .iter()
        .find(|task| task.status != og::TaskStatus::Succeeded)
    {
        candidate.reason = Some(format!(
            "first non-succeeded task {} is {:?}: {}",
            task.node_id,
            task.status,
            task.reason.as_deref().unwrap_or("no reason")
        ));
    }
    candidate.revision = candidate.revision.checked_add(1).context("revision overflow")?;
    candidate.updated_at = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Nanos, true);
    let status_text = enum_text(&status).unwrap_or_else(|_| "unknown".into());
    let detail = WorkflowActivityDetail {
        outcome: Some(status_text.clone()),
        reason: candidate.reason.clone(),
        ..WorkflowActivityDetail::default()
    };
    let workflow_id = candidate.pins.workflow_id.clone();
    let run_id = candidate.run_id.clone();
    persist_run(runtime, execution, run, candidate, true).await?;
    append_activity_logged(
        runtime,
        &orchestration_scope(&execution.caller),
        &workflow_id,
        &run_id,
        None,
        None,
        "run.finalized",
        &status_text,
        None,
        None,
        &detail,
    );
    Ok(())
}

fn method_domain_success(result: &Value) -> std::result::Result<bool, String> {
    if let Some(exit) = result.get("exit_code").and_then(Value::as_i64) {
        return Ok(exit == 0);
    }
    if let Some(success) = result.get("success").and_then(Value::as_bool) {
        return Ok(success);
    }
    Ok(true)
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

fn compute_ready_nodes(run: &og::WorkflowRun) -> Vec<String> {
    let mut ready = Vec::new();
    for node_id in &run.spec.workflow.topological_order {
        let Some(task) = run.tasks.iter().find(|task| &task.node_id == node_id) else {
            continue;
        };
        if !matches!(
            task.status,
            og::TaskStatus::PendingDependencies | og::TaskStatus::Ready
        ) {
            continue;
        }
        let dependencies: Vec<&str> = run
            .spec
            .workflow
            .connections
            .iter()
            .filter(|edge| &edge.to_node == node_id)
            .map(|edge| edge.from_node.as_str())
            .collect();
        let mut all_settled = true;
        let mut all_succeeded = true;
        let mut any_domain_failed = false;
        for dependency in &dependencies {
            let status = run
                .tasks
                .iter()
                .find(|task| task.node_id == *dependency)
                .map(|task| task.status)
                .unwrap_or(og::TaskStatus::PendingDependencies);
            if !status.settled() {
                all_settled = false;
                break;
            }
            if status != og::TaskStatus::Succeeded {
                all_succeeded = false;
            }
            if status == og::TaskStatus::DomainFailed {
                any_domain_failed = true;
            }
        }
        if !all_settled {
            continue;
        }
        let condition = run
            .spec
            .workflow
            .nodes
            .iter()
            .find(|node| &node.node_id == node_id)
            .and_then(|node| node.condition)
            .unwrap_or(og::NodeCondition::AllSucceeded);
        if match condition {
            og::NodeCondition::AllSucceeded => all_succeeded,
            og::NodeCondition::AnyDomainFailed => any_domain_failed,
            og::NodeCondition::AnySettled => true,
        } {
            ready.push(node_id.clone());
        }
    }
    ready
}

fn single_node_run_status(run: &og::WorkflowRun) -> (og::WorkflowRunStatus, Option<String>) {
    if run
        .tasks
        .iter()
        .any(|task| task.status == og::TaskStatus::OutcomeUnknown)
    {
        return (
            og::WorkflowRunStatus::OutcomeUnknown,
            Some("an operation outcome is unknown; original operation retained, no replay".into()),
        );
    }
    if run
        .tasks
        .iter()
        .any(|task| task.status == og::TaskStatus::NeedsReview)
    {
        return (
            og::WorkflowRunStatus::NeedsReview,
            Some("a task needs review before further dispatch".into()),
        );
    }
    if run.tasks.iter().all(|task| task.status.settled()) {
        if run
            .tasks
            .iter()
            .all(|task| task.status == og::TaskStatus::Succeeded)
        {
            return (og::WorkflowRunStatus::Succeeded, None);
        }
        return (
            og::WorkflowRunStatus::Failed,
            Some("one or more workflow tasks did not succeed".into()),
        );
    }
    (
        og::WorkflowRunStatus::NeedsReview,
        Some("ready nodes await explicit run_workflow_node dispatch".into()),
    )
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

fn pending_checkpoint_count(
    ctx: &BackendContext<'_>,
    run_id: &str,
) -> Result<u32, RuntimeError> {
    let scope = state_scope(ctx.caller);
    let records = ctx
        .runtime
        .core()
        .orchestration_list(&scope, DOMAIN, "checkpoint:", None, 256)
        .map_err(RuntimeError::before_effect)?;
    let mut count = 0u32;
    for (_, record) in records {
        if let Ok(checkpoint) = serde_json::from_value::<og::PendingCheckpoint>(record.value) {
            if checkpoint.run_id == run_id && checkpoint.status == og::CheckpointStatus::Pending {
                count = count.saturating_add(1);
            }
        }
    }
    Ok(count)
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
        let next = transition_status(&row.status, method, in_flight, force)?;
        persist_update(store, &execution, &mut row, next, in_flight, None)
            .await
            .map_err(RuntimeError::unknown)?;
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
            let (success, next, reason, summary) = match &outcome {
                Ok(Ok(result)) => match child_success(&binding.category, &result.result) {
                    Ok(true) => (true, if row.status == "cancel_requested" { "cancelled" } else if row.status == "pause_requested" { "paused" } else { "queued" }, None, Some(bounded(&result.result.to_string(), 2048))),
                    Ok(false) => (false, "failed", Some("step reported failure; completed effects are not undone".into()), None),
                    Err(error) => (false, "outcome_unknown", Some(bounded(&error.to_string(), 1024)), None),
                },
                Ok(Err(error)) => (false, if error.outcome_unknown() { "outcome_unknown" } else { "failed" }, Some(bounded(&error.message(), 1024)), None),
                Err(_) => (false, "outcome_unknown", Some("step deadline exceeded; effects may have occurred; no subsequent step or retry".into()), None),
            };
            let mut candidate = row.clone();
            candidate.document["deadline_exceeded"] = Value::Bool(outcome.is_err());
            candidate.document["actions"]
                .as_array_mut()
                .context("workflow actions corrupt")?
                .push(serde_json::to_value(RunAction {
                    method: name,
                    ok: success,
                    duration_ms: at.elapsed().as_millis() as u64,
                    error: reason.clone(),
                })?);
            if success {
                candidate.document["completed_steps"] = json!(index + 1);
            }
            if let Some(summary) = summary {
                candidate.document["summary"] = Value::String(summary);
            }
            persist_update(
                store.clone(),
                execution,
                &mut candidate,
                next,
                false,
                reason.as_deref(),
            )
            .await?;
            *row = candidate;
            let legacy_detail = WorkflowActivityDetail {
                outcome: Some(next.into()),
                reason: reason.clone(),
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

fn child_success(category: &str, result: &Value) -> Result<bool> {
    let exit = result.get("exit_code").and_then(Value::as_i64);
    if category == "execution" {
        return Ok(exit.context("execution result omitted exit_code")? == 0);
    }
    Ok(exit
        .map(|code| code == 0)
        .or_else(|| result.get("success").and_then(Value::as_bool))
        .unwrap_or(true))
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
            Some("execution owner unavailable; retained phase may have caused effects; never auto-replayed".into())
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
