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
use op_cozo_store::{CozoGraphShuttle, EpisodeScope, WorkflowExecutionRecord};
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
    collections::{BTreeMap, BTreeSet, HashMap},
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
    store: OnceCell<Arc<CozoGraphShuttle>>,
}
struct Execution {
    row: Mutex<WorkflowExecutionRecord>,
    caller: VerifiedCaller,
    started: AtomicBool,
    available: AtomicBool,
    changed: Notify,
    _slot: OwnedSemaphorePermit,
}
struct RunExecution {
    run: Mutex<og::WorkflowRun>,
    caller: VerifiedCaller,
    operation: MethodOperation,
    started: AtomicBool,
    available: AtomicBool,
    changed: Notify,
    _slot: OwnedSemaphorePermit,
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
            | "pause_workflow_run"
            | "resume_workflow_run"
            | "cancel_workflow_run"
            | "get_workflow_run"
            | "list_workflow_runs"
            | "list_pending_checkpoints"
            | "resume_checkpoint"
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

fn origin_lookup(lead: &og::LeadAgentSelector) -> Option<String> {
    match lead {
        og::LeadAgentSelector::Explicit { agent_id } => Some(agent_id.clone()),
        og::LeadAgentSelector::ComponentOwner { component } => Some(component.clone()),
        og::LeadAgentSelector::Malkovich => None,
    }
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
                    initialize.initialize_workflow_execution_store()
                })
                .await??;
                Ok::<_, anyhow::Error>(store)
            })
            .await
            .cloned()
    }

    pub(super) async fn dispatch(
        &self,
        ctx: &BackendContext<'_>,
        method: &str,
        args: &Value,
    ) -> Result<BackendOutcome, RuntimeError> {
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
        let result = RecordOutput {
            key: head_key,
            revision: commit.record.revision,
            value: commit.record.value,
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
        let object = value.as_object_mut().ok_or_else(|| {
            RuntimeError::before_effect(anyhow::anyhow!("workflow head is not an object"))
        })?;
        object.insert("disabled".into(), Value::Bool(true));
        let writer = core
            .orchestration_writer(ctx.operation, DOMAIN, &key)
            .map_err(RuntimeError::before_effect)?;
        ctx.caller
            .authority
            .revalidate()
            .await
            .map_err(|error| RuntimeError::denied(error.to_string()))?;
        let commit = core
            .orchestration_cas(&writer, Some(input.expected_revision), value)
            .map_err(RuntimeError::before_effect)?;
        let result = RecordOutput {
            key,
            revision: commit.record.revision,
            value: commit.record.value,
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
        let key = format!("graph:{id}");
        let record = ctx
            .runtime
            .core()
            .orchestration_get(&state_scope(ctx.caller), DOMAIN, &key)
            .map_err(RuntimeError::before_effect)?
            .ok_or_else(|| {
                RuntimeError::before_effect(anyhow::anyhow!("workflow does not exist"))
            })?;
        let version = record
            .value
            .get("version")
            .and_then(Value::as_u64)
            .ok_or_else(|| {
                RuntimeError::before_effect(anyhow::anyhow!(
                    "workflow head has no version"
                ))
            })?;
        let version_key = format!("graph_version:{id}:{version:020}");
        let version_record = ctx
            .runtime
            .core()
            .orchestration_get(&state_scope(ctx.caller), DOMAIN, &version_key)
            .map_err(RuntimeError::before_effect)?
            .ok_or_else(|| {
                RuntimeError::before_effect(anyhow::anyhow!(
                    "workflow version body does not exist"
                ))
            })?;
        let mut value = record.value;
        if let Some(object) = value.as_object_mut() {
            object.insert("workflow".into(), version_record.value);
        }
        let result = RecordOutput {
            key,
            revision: record.revision,
            value,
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
        let page = list_records(ctx, "graph:", &input)?;
        Ok(super::outcome(
            serde_json::to_value(page)?,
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
        let now = chrono::Utc::now();
        let accepted_at = now.to_rfc3339_opts(chrono::SecondsFormat::Nanos, true);
        let deadline = input.deadline_seconds.map(|seconds| {
            (now + chrono::Duration::seconds(seconds.min(86_400) as i64))
                .to_rfc3339_opts(chrono::SecondsFormat::Nanos, true)
        });
        let mut tasks = Vec::with_capacity(graph.topological_order.len());
        for node_id in &graph.topological_order {
            tasks.push(og::WorkflowTask {
                task_id: Uuid::new_v4().to_string(),
                node_id: node_id.clone(),
                status: og::TaskStatus::PendingDependencies,
                attempts: Vec::new(),
                result: None,
                reason: None,
                checkpoint_id: None,
            });
        }
        let spec = og::WorkflowRunSpec {
            run_id: run_id.clone(),
            workflow: graph.clone(),
            requestor: run_scope(ctx.caller),
            lead_agent: graph.lead_agent.clone(),
            accepted_at: accepted_at.clone(),
            budget_max_tasks: max_tasks,
            budget_deadline: deadline,
        };
        let run = og::WorkflowRun {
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
            reason: None,
            owner_epoch: self.inner.epoch.clone(),
            updated_at: accepted_at.clone(),
        };
        let value = serde_json::to_value(&run)?;
        if serde_json::to_vec(&value)?.len() > MAX_RUN_RECORD_BYTES {
            return Err(RuntimeError::before_effect(anyhow::anyhow!(
                "workflow run record exceeds capacity"
            )));
        }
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
        let summary = run_summary(&run, 0, true);
        let execution = Arc::new(RunExecution {
            run: Mutex::new(run),
            caller: ctx.caller.for_background(),
            operation: ctx.operation.clone(),
            started: AtomicBool::new(false),
            available: AtomicBool::new(true),
            changed: Notify::new(),
            _slot,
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

    pub(super) async fn after_commit(
        &self,
        ctx: &BackendContext<'_>,
        method: &str,
        result: &Value,
    ) -> Result<(), RuntimeError> {
        if method == "start_workflow" {
            return self.after_commit_legacy(ctx, result).await;
        }
        if !matches!(method, "run_workflow" | "resume_checkpoint") {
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
        tokio::spawn(async move {
            if let Err(error) = runner.execute_run(&runtime, &execution).await {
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
        let key = format!("run:{id}");
        let record = ctx
            .runtime
            .core()
            .orchestration_get(&state_scope(ctx.caller), DOMAIN, &key)
            .map_err(RuntimeError::before_effect)?
            .ok_or_else(|| RuntimeError::before_effect(anyhow::anyhow!("run does not exist")))?;
        let run: og::WorkflowRun = serde_json::from_value(record.value)
            .map_err(|error| RuntimeError::before_effect(anyhow::anyhow!("run record invalid: {error}")))?;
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
        let page = list_records(ctx, "run:", &input)?;
        Ok(super::outcome(
            serde_json::to_value(page)?,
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
            .cloned()
            .ok_or_else(|| {
                RuntimeError::before_effect(anyhow::anyhow!(
                    "workflow run owner is unavailable; reconcile original receipts"
                ))
            })?;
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
        if run.status.terminal() {
            return Err(RuntimeError::before_effect(anyhow::anyhow!(
                "workflow run is terminal"
            )));
        }
        let in_flight = run
            .tasks
            .iter()
            .any(|task| matches!(task.status, og::TaskStatus::Running | og::TaskStatus::Leased));
        let next = match method {
            "pause_workflow_run" => {
                if run.status == og::WorkflowRunStatus::Paused {
                    og::WorkflowRunStatus::Paused
                } else if in_flight {
                    og::WorkflowRunStatus::PauseRequested
                } else {
                    og::WorkflowRunStatus::Paused
                }
            }
            "resume_workflow_run" => {
                if matches!(
                    run.status,
                    og::WorkflowRunStatus::Paused | og::WorkflowRunStatus::PauseRequested
                ) {
                    og::WorkflowRunStatus::Queued
                } else {
                    return Err(RuntimeError::before_effect(anyhow::anyhow!(
                        "run is not paused"
                    )));
                }
            }
            "cancel_workflow_run" => {
                if in_flight && !input.force {
                    og::WorkflowRunStatus::CancelRequested
                } else if in_flight {
                    og::WorkflowRunStatus::CancelRequested
                } else {
                    og::WorkflowRunStatus::Cancelled
                }
            }
            _ => {
                return Err(RuntimeError::unsupported("unknown run control"));
            }
        };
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
        if next == og::WorkflowRunStatus::Cancelled {
            candidate.reason = Some("cancelled by verified control; effects are not undone".into());
        }
        let value = serde_json::to_value(&candidate)?;
        ctx.runtime
            .core()
            .orchestration_cas(&writer, Some(previous_revision), value)
            .map_err(RuntimeError::before_effect)?;
        *run = candidate;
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

    // ── Pending checkpoints ────────────────────────────────────────────────

    async fn list_pending_checkpoints(
        &self,
        ctx: &BackendContext<'_>,
        input: PageInput,
    ) -> Result<BackendOutcome, RuntimeError> {
        let page = list_records(ctx, "checkpoint:", &input)?;
        let entries = page
            .entries
            .into_iter()
            .filter(|entry| {
                serde_json::from_value::<og::PendingCheckpoint>(entry.value.clone())
                    .map(|checkpoint| checkpoint.status == og::CheckpointStatus::Pending)
                    .unwrap_or(false)
            })
            .collect::<Vec<_>>();
        let page = RecordPage {
            entries,
            truncated: page.truncated,
        };
        Ok(super::outcome(
            serde_json::to_value(page)?,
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
            let writer = core
                .orchestration_writer(ctx.operation, DOMAIN, &run_key)
                .map_err(RuntimeError::before_effect)?;
            core.orchestration_cas(
                &writer,
                Some(previous_revision),
                serde_json::to_value(&run)?,
            )
            .map_err(RuntimeError::before_effect)?;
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
        run.status = og::WorkflowRunStatus::Queued;
        run.reason = None;
        let writer = core
            .orchestration_writer(ctx.operation, DOMAIN, &run_key)
            .map_err(RuntimeError::before_effect)?;
        core.orchestration_cas(
            &writer,
            Some(previous_revision),
            serde_json::to_value(&run)?,
        )
        .map_err(RuntimeError::before_effect)?;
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
        let execution = Arc::new(RunExecution {
            run: Mutex::new(run.clone()),
            caller: ctx.caller.for_background(),
            operation: ctx.operation.clone(),
            started: AtomicBool::new(false),
            available: AtomicBool::new(true),
            changed: Notify::new(),
            _slot,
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

    // ── Graph run execution ────────────────────────────────────────────────

    async fn execute_run(&self, runtime: &Runtime, execution: &Arc<RunExecution>) -> Result<()> {
        loop {
            ensure!(
                execution.available.load(Ordering::Acquire),
                "workflow run durable owner unavailable"
            );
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
                match snapshot {
                    Some(snapshot) => {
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
                Ok(())
            }
            og::ObjectBinding::AgentRecord { .. } => {
                let mut run = execution.run.lock().await;
                let mut candidate = run.clone();
                let task = candidate
                    .tasks
                    .iter_mut()
                    .find(|task| task.node_id == node_id)
                    .context("task disappeared")?;
                task.status = og::TaskStatus::NeedsReview;
                task.reason =
                    Some("agent plugin execution binding is not delivered in this controller".into());
                candidate.status = og::WorkflowRunStatus::NeedsReview;
                candidate.reason =
                    Some("agent node requires agent controller availability".into());
                candidate.revision = candidate.revision.checked_add(1).context("revision overflow")?;
                candidate.updated_at =
                    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Nanos, true);
                persist_run(runtime, execution, &mut run, candidate, true).await?;
                Ok(())
            }
            og::ObjectBinding::Operation { method, .. } => {
                let resolved_args = args;
                // Durable lease + operation ID are committed before dispatch.
                let operation_id = Uuid::new_v4();
                let attempt_id = Uuid::new_v4().to_string();
                let now = chrono::Utc::now();
                let deadline = (now + chrono::Duration::seconds(STEP_TIMEOUT_SECS as i64))
                    .to_rfc3339_opts(chrono::SecondsFormat::Nanos, true);
                let fence;
                {
                    let mut run = execution.run.lock().await;
                    fence = run.revision.checked_add(1).context("lease fence overflow")?;
                    let mut candidate = run.clone();
                    let task = candidate
                        .tasks
                        .iter_mut()
                        .find(|task| task.node_id == node_id)
                        .context("task disappeared")?;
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
                let attribution = {
                    let run = execution.run.lock().await;
                    attribution_for(
                        &execution.caller,
                        "workflow-object-graph",
                        &run.run_id,
                        node_id,
                        &attempt_id,
                        &run.run_id,
                        origin_lookup(&run.spec.lead_agent),
                    )
                };
                let call = workflow_checkpoint(
                    &execution.caller,
                    &node.plugin_id,
                    &method,
                    &resolved_args,
                    attribution,
                )?;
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
                candidate.updated_at = finished;
                persist_run(runtime, execution, &mut run, candidate, true).await?;
                Ok(())
            }
        }
    }
}

async fn persist_run(
    runtime: &Runtime,
    execution: &Arc<RunExecution>,
    current: &mut og::WorkflowRun,
    candidate: og::WorkflowRun,
    in_flight_safe: bool,
) -> Result<()> {
    let key = format!("run:{}", candidate.run_id);
    let writer = runtime
        .core()
        .orchestration_writer(&execution.operation, DOMAIN, &key)?;
    let value = serde_json::to_value(&candidate)?;
    if serde_json::to_vec(&value)?.len() > MAX_RUN_RECORD_BYTES {
        bail!("workflow run record exceeds capacity");
    }
    let previous = current.revision;
    let result = if in_flight_safe {
        runtime
            .core()
            .orchestration_cas(&writer, Some(previous), value)
    } else {
        runtime
            .core()
            .orchestration_cas(&writer, Some(previous), value)
    };
    match result {
        Ok(_) => {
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
            next.revision = next.revision.checked_add(1).context("revision overflow")?;
            next.updated_at =
                chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Nanos, true);
            persist_run(runtime, execution, run, next, true).await?;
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
                let mut next = candidate.clone();
                let task = next
                    .tasks
                    .iter_mut()
                    .find(|task| task.node_id == node_id)
                    .context("task missing")?;
                task.status = og::TaskStatus::NeedsReview;
                task.checkpoint_id = Some(checkpoint_id.clone());
                task.reason = Some(format!("pending checkpoint {checkpoint_id}"));
                next.status = og::WorkflowRunStatus::NeedsReview;
                next.reason = Some(format!("pending checkpoint {checkpoint_id}"));
                next.revision = next.revision.checked_add(1).context("revision overflow")?;
                next.updated_at =
                    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Nanos, true);
                persist_run(runtime, execution, run, next, true).await?;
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
    persist_run(runtime, execution, run, candidate, true).await?;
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

fn run_summary(
    run: &og::WorkflowRun,
    pending_checkpoints: u32,
    owned: bool,
) -> WorkflowRunSummaryOutput {
    let interrupted = !owned && !run.status.terminal();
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
        lead_agent: run.spec.lead_agent.clone(),
        catalog_revision: run.pins.catalog_revision.clone(),
        policy_revision: run.pins.policy_revision,
        tasks: run.tasks.clone(),
        reason,
        pending_checkpoints,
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

fn list_records(
    ctx: &BackendContext<'_>,
    prefix: &str,
    input: &PageInput,
) -> Result<RecordPage, RuntimeError> {
    let limit = input.limit.unwrap_or(64).clamp(1, 256) as usize;
    let after = input.after.as_deref();
    let fetch = if limit < 256 { limit + 1 } else { 256 };
    let rows = ctx
        .runtime
        .core()
        .orchestration_list(
            &state_scope(ctx.caller),
            DOMAIN,
            prefix,
            after,
            fetch,
        )
        .map_err(RuntimeError::before_effect)?;
    let truncated = rows.len() > limit || (limit == 256 && rows.len() == 256);
    let entries = rows
        .into_iter()
        .take(limit)
        .map(|(key, record)| RecordEntry {
            key,
            revision: record.revision,
            value: record.value,
        })
        .collect();
    Ok(RecordPage { entries, truncated })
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
        let execution = Arc::new(Execution {
            row: Mutex::new(row),
            caller: ctx.caller.for_background(),
            started: AtomicBool::new(false),
            available: AtomicBool::new(true),
            changed: Notify::new(),
            _slot: permit,
        });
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
