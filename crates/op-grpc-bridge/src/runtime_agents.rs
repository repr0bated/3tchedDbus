//! AgentController: durable lasting-agent records, ownership, messages,
//! step versions and request (workstack) records over the core orchestration
//! append owner. This module never decides grants; every effect uses the role
//! container's identity-bound FUSE path.
use crate::core::{
    BackendStateUpdate, BridgeCore, MethodOperation, OrchestrationRecord,
    OrchestrationRecordUpdate, StateScope,
};
use crate::runtime::{
    BackendContext, BackendOutcome, CallCheckpoint, CallClass, CheckpointEvidenceOwner,
    CheckpointPolicy, CheckpointStage, CheckpointTarget, GroundedOutcome, Runtime, RuntimeError,
    VerifiedCaller,
};
use crate::runtime_step::{self, StepInputs, StepLauncher};
use op_execution_tracker::DelegationAttribution;
use op_plugins::state_plugins::execution_delegation::{CanonicalExecutorRole, ResolveExecutorInput};
use op_state_store::method_receipt::MethodExecutionReceipt;
use std::sync::Arc;
use crate::source_graph::SOURCE_GRAPH;
use op_agents::agent::*;
use op_agents::improvement::{self, ReplayScore, StepProgress, Turn};
use op_agents::judgment::{self, CandidateDescription, ShortlistOutcome};
use op_agents::dynamic::assemble::{ContextBudget, TaskContext};
use op_agents::dynamic::pieces::{ComponentData, PieceLibrary, PieceSource};
use op_agents::orchestration::*;
use op_agents::recipes::{
    self, AgentDefinition, AgentOrigin, ExecutorDelegationRole, OperationBinding, PieceRef,
    RecipeStatus, RunBudget, SourceRef, UtilityPolicy,
};
use op_agents::step::{
    self, FactsBuilder, HostStepPolicy, StepState, StepMessage, STATUS_DONE, STATUS_NEEDS_REVIEW,
};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

pub(crate) mod chatbot;
pub(crate) mod search;
mod lead;
mod improvement_gate;
mod specialist;
pub(crate) mod inventory;
mod succession;
mod inbox;
mod timer;
mod evidence;
mod coordination;
pub(crate) use inbox::{after_commit, workflow_changed};

const METHODS: &[&str] = &[
    "list_agents",
    "get_agent",
    "find_owner",
    "submit_request",
    "get_workstack",
    "list_workstacks",
    "pause_workstack",
    "resume_workstack",
    "cancel_workstack",
    "add_notes",
    "check_step",
    "submit_step",
    "set_step_goals",
    "hold_agent",
    "release_agent",
    "disable_agent",
    "correct_agent",
    "list_execution_roles",
    "get_execution_role",
    "list_utility_policies",
    "get_utility_policy",
    "put_execution_role",
    "disable_execution_role",
    "put_utility_policy",
    "disable_utility_policy",
    "get_workstack_result",
    "list_pending_checkpoints",
    "resume_checkpoint",
    "list_agent_activity",
    "get_agent_activity",
    "sync_component_owners",
    "workflow_changed",
    "timer_elapsed",
    "search_improvement",
    "record_chat_turn",
    "rate_chat_turn",
    "get_chat_plan",
    "set_chat_plan",
    "search_step",
];

pub(crate) fn supports(plugin: &str, method: &str) -> bool {
    plugin == "agents" && METHODS.contains(&method)
}

fn refused(message: impl Into<String>) -> RuntimeError {
    RuntimeError::before_effect(anyhow::anyhow!(message.into()))
}

fn parse<T: DeserializeOwned>(args: &Value) -> Result<T, RuntimeError> {
    serde_json::from_value(args.clone()).map_err(|error| RuntimeError::before_effect(error.into()))
}

fn outcome(ctx: &BackendContext<'_>, result: Value) -> BackendOutcome {
    BackendOutcome {
        result,
        state: BackendStateUpdate::Unchanged,
        scope: ctx.caller.private_scope(),
        additional: Vec::new(),
        guard: None,
    }
}

fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

fn hex_encode(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher.finalize().iter().map(|b| format!("{b:02x}")).collect()
}


fn load_step_goals(agent: &AgentRecord) -> Option<&Value> {
    agent.step_goals.as_ref()?.get("goals")
}

fn step_case_inputs(case: &StepCase) -> Result<StepInputs, String> {
    let size = step::STATE_BYTES + step::MESSAGE_BYTES + step::FACTS_BYTES;
    let input = improvement::unpack(&case.input_hex, size).map_err(|error| error.to_string())?;
    split_step_inputs(&input)
}

/// State, message and facts, one after the other.
fn split_step_inputs(input: &[u8]) -> Result<StepInputs, String> {
    let (state, rest) = input
        .split_first_chunk()
        .ok_or("step input lacks its state")?;
    let (message, rest) = rest
        .split_first_chunk()
        .ok_or("step input lacks its message")?;
    let facts = rest
        .try_into()
        .map_err(|_| "step input length differs from state+message+facts")?;
    Ok(StepInputs {
        state: *state,
        message: *message,
        facts,
    })
}

/// Public expectations are independent of the executable. The existing
/// hidden variations are generated separately, never exposed in that catalog.
async fn standard_cases(hidden: bool) -> Result<Vec<StepCase>, RuntimeError> {
    if !hidden {
        return improvement::public_cases().map_err(RuntimeError::before_effect);
    }
    let (base, _) = step::step_source_digest(runtime_step::BASE_STEP_HEX)
        .map_err(|error| RuntimeError::before_effect(error.into()))?;
    let launcher = StepLauncher::default();
    let mut cases = Vec::new();
    for (name, input) in
        improvement::standard_inputs(hidden).map_err(RuntimeError::before_effect)?
    {
        let inputs = split_step_inputs(&input)
            .map_err(|error| RuntimeError::before_effect(anyhow::anyhow!(error)))?;
        let (status, output) = launcher.run(&base, &inputs, None).await?;
        if status != STATUS_DONE {
            return Err(refused(format!("base step returned status {status} for {name}")));
        }
        let (_, actions) = StepInputs::decode_outputs(&output)?;
        cases.push(StepCase {
            name: name.into(),
            input_hex: improvement::pack(&input),
            output_hex: improvement::pack(&actions),
        });
    }
    Ok(cases)
}

fn private_scope(ctx: &BackendContext<'_>) -> StateScope {
    ctx.caller.private_scope()
}

#[derive(Clone)]
struct AgentOperationCheckpoint {
    requestor: VerifiedCaller,
    intent: ResolveExecutorInput,
    operation: OperationBinding,
    inference: Option<op_agents::recipes::ProviderDelegation>,
    binding_digest: String,
    child_operation_id: Uuid,
    arguments_digest: String,
    executor_principal_id: String,
    executor_session_id: String,
    executor_session_genesis: String,
    attribution: DelegationAttribution,
}

#[async_trait::async_trait]
impl CheckpointEvidenceOwner for AgentOperationCheckpoint {
    async fn revalidate_binding(
        &self,
        runtime: &Runtime,
        caller: &VerifiedCaller,
        target: &CheckpointTarget,
        _stage: CheckpointStage,
    ) -> Result<(), RuntimeError> {
        if caller.principal_id != self.executor_principal_id
            || caller.session_id != self.executor_session_id
            || caller.session_genesis != self.executor_session_genesis
            || target.operation_id != self.child_operation_id
            || target.plugin_id != self.operation.plugin_id
            || target.method != self.operation.method
            || target.schema_hash != self.operation.schema_hash
            || target.arguments_digest != self.arguments_digest
            || target.attribution.as_ref() != Some(&self.attribution)
        {
            return Err(RuntimeError::denied(
                "agent operation checkpoint differs from its approved binding",
            ));
        }
        let resolved = crate::runtime_execution_delegation::resolve_binding(
            runtime,
            &self.requestor,
            &self.intent,
        )
        .await?;
        let digest = BridgeCore::method_value_digest(
            &serde_json::to_value(&resolved.binding)
                .map_err(|error| RuntimeError::before_effect(error.into()))?,
        )
        .map_err(RuntimeError::before_effect)?;
        if resolved.operation != self.operation
            || resolved.executor.principal_id != self.executor_principal_id
            || resolved.executor.session_id != self.executor_session_id
            || resolved.executor.session_genesis != self.executor_session_genesis
            || digest != self.binding_digest
        {
            return Err(RuntimeError::denied(
                "agent execution role binding changed before dispatch",
            ));
        }
        Ok(())
    }

    async fn revalidate_provider_binding(
        &self,
        runtime: &Runtime,
        caller: &VerifiedCaller,
        target: &CheckpointTarget,
        profile: &op_agents::inference::NativeProviderProfile,
    ) -> Result<(), RuntimeError> {
        self.revalidate_binding(runtime, caller, target, CheckpointStage::Preflight).await?;
        let approved = self.inference.as_ref()
            .ok_or_else(|| RuntimeError::denied("operation cannot select a provider"))?;
        if approved.operation != self.operation || &approved.profile != profile {
            return Err(RuntimeError::denied("provider route no longer matches approved inference"));
        }
        Ok(())
    }

    async fn capture_completed(
        &self,
        _runtime: &Runtime,
        _caller: &VerifiedCaller,
        target: &CheckpointTarget,
        _result: &Value,
        receipt: &MethodExecutionReceipt,
    ) -> Result<(), RuntimeError> {
        if target.operation_id != self.child_operation_id
            || receipt.operation_id != self.child_operation_id.to_string()
            || receipt.plugin_id != self.operation.plugin_id
            || receipt.method != self.operation.method
            || (self.operation.method == "execute_in_owned_container"
                && _result["session_id"].as_str() != Some(self.executor_session_id.as_str()))
        {
            return Err(RuntimeError::unknown(anyhow::anyhow!(
                "agent operation receipt attribution differs"
            )));
        }
        Ok(())
    }

    async fn validate_committed_judgment(
        &self,
        _runtime: &Runtime,
        _caller: &VerifiedCaller,
        _target: &CheckpointTarget,
        _stage: CheckpointStage,
    ) -> Result<(), RuntimeError> {
        Err(RuntimeError::denied(
            "agent operation uses deterministic receipt grounding",
        ))
    }

    async fn ground_response(
        &self,
        _runtime: &Runtime,
        _caller: &VerifiedCaller,
        target: &CheckpointTarget,
        result: &Value,
        receipt: &MethodExecutionReceipt,
    ) -> Result<GroundedOutcome, RuntimeError> {
        if target.operation_id != self.child_operation_id
            || receipt.operation_id != self.child_operation_id.to_string()
        {
            return Err(RuntimeError::unknown(anyhow::anyhow!(
                "agent operation output has another receipt"
            )));
        }
        Ok(if !receipt.success || !domain_succeeded(result) {
            GroundedOutcome::DomainFailed
        } else {
            GroundedOutcome::Succeeded
        })
    }
}

fn domain_succeeded(result: &Value) -> bool {
    result.get("success").and_then(Value::as_bool) != Some(false)
        && result.get("exit_code").and_then(Value::as_i64).is_none_or(|code| code == 0)
}

struct RootBudgetReservationGuard {
    store: Arc<op_cozo_store::CozoGraphShuttle>,
    scope: op_cozo_store::OrchestrationScope,
    root_id: String,
    reservation_id: String,
    resolved: bool,
}

impl RootBudgetReservationGuard {
    fn commit(mut self) -> Result<(), RuntimeError> {
        match self.store.commit_orchestration_budget_reservation(
            &self.scope,
            &self.root_id,
            &self.reservation_id,
        ) {
            Ok(_) => {
                self.resolved = true;
                Ok(())
            }
            Err(error) => {
                // Leave resolved=false so Drop attempts release. If the store
                // actually committed before returning an ambiguous error, the
                // store refuses releasing a committed reservation; the failure
                // is returned truthfully to the caller and logged by Drop.
                Err(RuntimeError::before_effect(error.into()))
            }
        }
    }
}

impl Drop for RootBudgetReservationGuard {
    fn drop(&mut self) {
        if !self.resolved {
            if let Err(error) = self.store.release_orchestration_budget(
                &self.scope,
                &self.root_id,
                &self.reservation_id,
            ) {
                tracing::warn!(
                    %error,
                    root_id = %self.root_id,
                    reservation_id = %self.reservation_id,
                    "root budget reservation release failed on drop"
                );
            }
            self.resolved = true;
        }
    }
}

struct OrchestrationSlotGuard {
    store: Arc<op_cozo_store::CozoGraphShuttle>,
    kind: String,
    owner_id: String,
}

pub(crate) static AGENT_AVAILABLE: tokio::sync::Notify = tokio::sync::Notify::const_new();

impl Drop for OrchestrationSlotGuard {
    fn drop(&mut self) {
        if self.store.release_orchestration_slot(&self.kind, &self.owner_id).is_ok()
            && self.kind == "agent"
        {
            AGENT_AVAILABLE.notify_waiters();
        }
    }
}

fn graph_id(component_id: &str) -> String {
    if component_id.starts_with("crate:") {
        return component_id.split('/').next().unwrap_or(component_id).to_owned();
    }
    match component_id.strip_prefix("service:") {
        Some(name) => format!("runit:{name}"),
        None => component_id.to_owned(),
    }
}

fn source_components() -> Vec<LiveComponent> {
    let mut found = Vec::new();
    for node in &SOURCE_GRAPH.nodes {
        let (kind, name, locator) = match node.label.as_str() {
            "crate" => ("crate", node.id.strip_prefix("crate:"), &node.props["path"]),
            "runit_service" if node.props["retired"] != true => {
                ("service", node.id.strip_prefix("runit:"), &node.props["run"])
            }
            _ => continue,
        };
        let (Some(name), Some(locator)) = (name, locator.as_str()) else {
            continue;
        };
        let digest = node.props["tree"].as_str().unwrap_or_default();
        found.push(LiveComponent {
            component_id: format!("{kind}:{name}"),
            kind: kind.into(),
            digest: digest.to_owned(),
            source_readable: !digest.is_empty(),
            modules: None,
            description: node.props["description"]
                .as_str()
                .filter(|text| !text.is_empty())
                .map_or_else(|| format!("{kind} {name}"), str::to_owned),
            locator: locator.to_owned(),
        });
    }
    found
}

/// What a component depends on and what depends on it.
fn source_neighbours(component_id: &str) -> Vec<String> {
    let node = graph_id(component_id);
    SOURCE_GRAPH
        .edges
        .iter()
        .filter(|edge| edge.rel == "depends_on")
        .filter_map(|edge| match (edge.src == node, edge.dst == node) {
            (true, _) => Some(edge.dst.clone()),
            (_, true) => Some(edge.src.clone()),
            _ => None,
        })
        .collect::<BTreeSet<_>>()
        .into_iter()
        .take(64)
        .collect()
}

/// The crate that a path in the repository belongs to.
fn resource_component(path: &str) -> Option<String> {
    let path = path.strip_prefix("/srv/git/3tchedDbus/").unwrap_or(path);
    let name = path.trim_start_matches('/').strip_prefix("crates/")?;
    let name = name.split('/').next().filter(|name| !name.is_empty())?;
    SOURCE_GRAPH
        .nodes
        .iter()
        .find(|node| node.label == "crate" && node.props["path"] == format!("crates/{name}"))
        .map(|node| node.id.clone())
}

#[derive(Clone)]
struct LiveComponent {
    component_id: String,
    kind: String,
    digest: String,
    source_readable: bool,
    modules: Option<Vec<String>>,
    description: String,
    locator: String,
}

struct EffectOutcome {
    plugin_id: String,
    method: String,
    /// Absent when the agent thought with the caller's own chat model, which
    /// runs inside this operation and has no receipt of its own.
    receipt: Option<MethodExecutionReceipt>,
    result: Value,
    /// What the agent's model answered, for the one who asked.
    answer: Option<String>,
}

/// Offered to a step as an operation: ask the model this agent thinks with.
const THINK: (&str, &str) = ("agents", "think");
const MAX_ANSWER_BYTES: usize = 16 * 1024;
/// A step goes on with the same message after it studied or thought.
const MAX_STEPS_PER_MESSAGE: u32 = 4;

/// The model behind an agent.
enum Thinker {
    /// The caller's own chat model: `chatbot`, and `malkovich` for the control plane.
    Chat { control_plane: bool },
    /// The model bound to the container the agent works in.
    Bound(CanonicalExecutorRole, Box<op_agents::recipes::ProviderDelegation>),
}

fn thinking_arguments(inference: &op_agents::recipes::ProviderDelegation, prompt: &str) -> Value {
    if inference.operation.plugin_id == "ai_sdk" {
        json!({"model": inference.profile.model, "prompt": prompt})
    } else {
        json!({
            "messages": [{"role": "user", "content": prompt}],
            "max_output_tokens": inference.token_quote.clamp(1, 32_768),
        })
    }
}

fn clip(text: &str, bytes: usize) -> &str {
    &text[..text.floor_char_boundary(bytes)]
}

fn action_kind_name(kind: AgentActionKind) -> &'static str {
    match kind {
        AgentActionKind::Think => "think",
        AgentActionKind::Find => "find",
        AgentActionKind::Ask => "ask",
        AgentActionKind::Reply => "reply",
        AgentActionKind::Call => "call",
        AgentActionKind::Run => "run",
        AgentActionKind::Study => "study",
        AgentActionKind::Improve => "improve",
        AgentActionKind::Split => "split",
        AgentActionKind::Merge => "merge",
        AgentActionKind::Wait => "wait",
        AgentActionKind::Review => "review",
        AgentActionKind::Finish => "finish",
    }
}

#[derive(Debug, Clone, Default)]
struct ActivityDraft {
    workstack_id: Option<String>,
    run_id: Option<String>,
    task_id: Option<String>,
    message_id: Option<String>,
    operation_id: Option<String>,
    step_digest: Option<String>,
    input_digest: Option<String>,
    detail: Value,
}

pub(crate) struct AgentController<'a> {
    runtime: &'a crate::runtime::Runtime,
}

impl<'a> AgentController<'a> {
    pub(crate) fn new(runtime: &'a crate::runtime::Runtime) -> Self {
        Self { runtime }
    }

    fn core(&self) -> &crate::core::BridgeCore {
        self.runtime.core()
    }

    fn orchestration_scope(caller: &crate::runtime::VerifiedCaller) -> op_cozo_store::OrchestrationScope {
        op_cozo_store::OrchestrationScope {
            principal_id: caller.principal_id.clone(),
            session_id: caller.session_id.clone(),
            session_genesis: caller.session_genesis.clone(),
        }
    }

    fn reserve_root_budget(
        &self,
        caller: &crate::runtime::VerifiedCaller,
        root_id: &str,
        domain: &str,
        reservation_id: &str,
        asks: u32,
        tasks: u32,
        nodes: u32,
    ) -> Result<op_cozo_store::RootBudgetReservation, RuntimeError> {
        let store = self.runtime.chat().episode_store().clone();
        let scope = Self::orchestration_scope(caller);
        store
            .reserve_orchestration_budget(
                &scope,
                root_id,
                domain,
                reservation_id,
                asks,
                tasks,
                nodes,
            )
            .map_err(|error| RuntimeError::review(format!("shared root budget refused: {error}")))
    }

    fn reserve_root_budget_guard(
        &self,
        caller: &crate::runtime::VerifiedCaller,
        root_id: &str,
        domain: &str,
        reservation_id: &str,
        asks: u32,
        tasks: u32,
        nodes: u32,
    ) -> Result<RootBudgetReservationGuard, RuntimeError> {
        let store = self.runtime.chat().episode_store().clone();
        let scope = Self::orchestration_scope(caller);
        store
            .reserve_orchestration_budget(
                &scope,
                root_id,
                domain,
                reservation_id,
                asks,
                tasks,
                nodes,
            )
            .map_err(|error| RuntimeError::review(format!("shared root budget refused: {error}")))?;
        Ok(RootBudgetReservationGuard {
            store,
            scope,
            root_id: root_id.to_owned(),
            reservation_id: reservation_id.to_owned(),
            resolved: false,
        })
    }

    fn commit_root_budget(
        &self,
        caller: &crate::runtime::VerifiedCaller,
        root_id: &str,
        reservation_id: &str,
    ) -> Result<(), RuntimeError> {
        let store = self.runtime.chat().episode_store().clone();
        let scope = Self::orchestration_scope(caller);
        store
            .commit_orchestration_budget_reservation(&scope, root_id, reservation_id)
            .map(|_| ())
            .map_err(|error| RuntimeError::before_effect(error.into()))
    }

    fn release_root_budget(
        &self,
        caller: &crate::runtime::VerifiedCaller,
        root_id: &str,
        reservation_id: &str,
    ) {
        let store = self.runtime.chat().episode_store().clone();
        let scope = Self::orchestration_scope(caller);
        let _ = store.release_orchestration_budget(&scope, root_id, reservation_id);
    }

    fn acquire_slot(
        &self,
        kind: &str,
        owner_id: &str,
        ttl_seconds: u64,
    ) -> Result<OrchestrationSlotGuard, RuntimeError> {
        let store = self.runtime.chat().episode_store().clone();
        store
            .acquire_orchestration_slot(kind, owner_id, ttl_seconds)
            .map_err(|error| RuntimeError::review(format!("orchestration slot unavailable: {error}")))?;
        Ok(OrchestrationSlotGuard {
            store,
            kind: kind.to_owned(),
            owner_id: owner_id.to_owned(),
        })
    }

    pub(crate) fn load_agent(
        &self,
        scope: &StateScope,
        agent_id: &str,
    ) -> Result<Option<AgentRecord>, RuntimeError> {
        let record = self
            .core()
            .orchestration_get(scope, AGENT_DOMAIN, &agent_key(agent_id))
            .map_err(RuntimeError::before_effect)?;
        if let Some(record) = record {
            let mut agent: AgentRecord = serde_json::from_value(record.value)
                .map_err(|error| RuntimeError::before_effect(error.into()))?;
            self.project_step(&mut agent)?;
            agent
                .validate()
                .map_err(RuntimeError::before_effect)?;
            return Ok(Some(agent));
        }
        let mut builtin = builtin_agents().into_iter()
            .find(|(agent, _)| agent.agent_id == agent_id).map(|(agent, _)| agent);
        if let Some(agent) = &mut builtin { self.project_step(agent)?; }
        Ok(builtin)
    }

    fn load_agent_record_envelope(
        &self,
        scope: &StateScope,
        agent_id: &str,
    ) -> Result<Option<OrchestrationRecord>, RuntimeError> {
        let mut envelope = self.core().orchestration_get(scope, AGENT_DOMAIN, &agent_key(agent_id))?;
        if let Some(row) = &mut envelope {
            let mut agent: AgentRecord = serde_json::from_value(row.value.take())
                .map_err(|e| RuntimeError::before_effect(e.into()))?;
            self.project_step(&mut agent)?;
            row.value = serde_json::to_value(agent).map_err(|e| RuntimeError::before_effect(e.into()))?;
        }
        Ok(envelope)
    }

    fn load_agent_version(
        &self,
        scope: &StateScope,
        agent_id: &str,
        version: u64,
    ) -> Result<Option<AgentVersion>, RuntimeError> {
        let record = self
            .core()
            .orchestration_get(
                scope,
                AGENT_DOMAIN,
                &agent_version_key(agent_id, version),
            )
            .map_err(RuntimeError::before_effect)?;
        record
            .map(|record| {
                let version: AgentVersion = serde_json::from_value(record.value)
                    .map_err(|error| RuntimeError::before_effect(error.into()))?;
                version
                    .validate()
                    .map_err(RuntimeError::before_effect)?;
                Ok(version)
            })
            .transpose()
    }

    fn builtin_bundle(
        &self,
        agent_id: &str,
    ) -> Result<Option<(AgentRecord, AgentVersion)>, RuntimeError> {
        Ok(builtin_agents()
            .into_iter()
            .find(|(agent, _)| agent.agent_id == agent_id))
    }

    async fn require_owner_person(&self, caller: &crate::runtime::VerifiedCaller) -> Result<(), RuntimeError> {
        if !caller.direct_user_action() {
            return Err(RuntimeError::denied(
                "owner-person method requires a direct verified person call",
            ));
        }
        let claims = caller.claims();
        if claims.principal_kind != "wireguard-principal" || claims.wireguard_pubkey.is_empty() {
            return Err(RuntimeError::review(
                "owner-person check lacks a verified human principal",
            ));
        }
        let record = crate::human_principal_registry::get_by_pubkey_strict(
            &claims.wireguard_pubkey,
        )
        .await
        .map_err(|_| RuntimeError::review("human principal registry is unavailable"))?;
        let Some(record) = record else {
            return Err(RuntimeError::denied(
                "caller is not a registered human owner",
            ));
        };
        if record.revoked_at != 0 || record.principal_id != caller.principal_id {
            return Err(RuntimeError::denied(
                "caller human principal is revoked or mismatched",
            ));
        }
        Ok(())
    }

    fn page(
        &self,
        scope: &StateScope,
        prefix: &str,
        input: &PageInput,
    ) -> Result<Vec<(String, OrchestrationRecord)>, RuntimeError> {
        input.validate().map_err(RuntimeError::before_effect)?;
        self.core()
            .orchestration_list(
                scope,
                AGENT_DOMAIN,
                prefix,
                input.after.as_deref(),
                usize::from(input.limit),
            )
            .map_err(RuntimeError::before_effect)
    }

    pub(crate) fn load_workstack(
        &self,
        scope: &StateScope,
        id: &str,
    ) -> Result<Option<(WorkstackRecord, OrchestrationRecord)>, RuntimeError> {
        let key = if id.starts_with("workstack:") {
            workstack_key(id)
        } else {
            workstack_key(&format!("workstack:{id}"))
        };
        self.core()
            .orchestration_get(scope, AGENT_DOMAIN, &key)
            .map_err(RuntimeError::before_effect)?
            .map(|record| {
                let ws: WorkstackRecord = serde_json::from_value(record.value.clone())
                    .map_err(|error| RuntimeError::before_effect(error.into()))?;
                ws.validate().map_err(RuntimeError::before_effect)?;
                Ok((ws, record))
            })
            .transpose()
    }

    pub(crate) fn owner_of(
        &self,
        scope: &StateScope,
        component: &str,
    ) -> Result<Option<String>, RuntimeError> {
        let record = self
            .core()
            .orchestration_get(scope, AGENT_DOMAIN, &owner_key(component))
            .map_err(RuntimeError::before_effect)?;
        Ok(record.and_then(|record| {
            record
                .value
                .get("agent_id")
                .and_then(Value::as_str)
                .map(str::to_owned)
        }))
    }

    pub(crate) fn summarize(&self, ws: &WorkstackRecord) -> RunSummary {
        RunSummary {
            workstack_id: ws.workstack_id.clone(),
            root_id: ws.root_id.clone(),
            requestor_principal_id: ws.requestor_principal_id.clone(),
            requestor_session_id: ws.requestor_session_id.clone(),
            lead_agent_id: ws.lead_agent_id.clone(),
            lifecycle: ws.lifecycle,
            agents_asked: ws.agents_asked.clone(),
            phases: ws.phases.clone(),
            budget: ws.budget.clone(),
            evidence: ws.evidence.clone(),
            result: ws.result.clone(),
            revision: ws.revision,
            created_at_unix_ms: ws.created_at_unix_ms,
            updated_at_unix_ms: ws.updated_at_unix_ms,
            pending_reasons: ws.pending_reasons.clone(),
            outcome: Some(MethodOutcome::Available),
            reason: None,
        }
    }

    fn agent_summary(agent: &AgentRecord) -> AgentSummary {
        AgentSummary {
            agent_id: agent.agent_id.clone(),
            components: agent.components.clone(),
            role: agent.role.clone(),
            status: agent.status,
            definition_version: agent.definition_version,
            step_digest: agent.step_digest.clone(),
            revision: agent.revision,
            open_request_count: agent.open_request_count,
            updated_at_unix_ms: agent.updated_at_unix_ms,
        }
    }

    fn definition_view(version: &AgentVersion) -> AgentDefinitionView {
        AgentDefinitionView {
            agent_id: version.agent_id.clone(),
            version: version.version,
            content_digest: version.content_digest.clone(),
            name: version.name.clone(),
            purpose: version.purpose.clone(),
            status: RecipeStatus::Enabled,
            components: version.components.clone(),
            neighbours: version.neighbours.clone(),
            piece_refs: version.piece_refs.clone(),
            source_refs: version.source_refs.clone(),
            input_contract: version.input_contract.clone(),
            output_contract: version.output_contract.clone(),
            execution_role_id: version.execution_role_id.clone(),
            required_operations: version.required_operations.clone(),
            origin: version.origin.clone(),
            parent_version: version.parent_version,
            changed: version.changed.clone(),
        }
    }

    fn step_view_from_record(&self, scope: &StateScope, digest: &str) -> Option<AgentStepVersionView> {
        let record = self
            .core()
            .orchestration_get(scope, AGENT_DOMAIN, &step_key(digest))
            .ok()??;
        let value = record.value;
        let steps_run: Vec<GateStepResult> = value
            .get("gate_steps_run")
            .cloned()
            .and_then(|v| serde_json::from_value(v).ok())
            .unwrap_or_default();
        let first_failure: Option<GateStepResult> = value
            .get("first_failure")
            .cloned()
            .filter(|v| !v.is_null())
            .and_then(|v| serde_json::from_value(v).ok());
        Some(AgentStepVersionView {
            digest: value
                .get("digest")
                .and_then(Value::as_str)
                .unwrap_or(digest)
                .to_owned(),
            form_version: value
                .get("form_version")
                .and_then(Value::as_u64)
                .unwrap_or(1) as u16,
            passed_gate: value
                .get("gate_passed")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            steps_run,
            first_failure,
            created_at_unix_ms: value
                .get("created_at_unix_ms")
                .and_then(Value::as_i64)
                .unwrap_or(0),
        })
    }

    fn agent_view(
        &self,
        scope: &StateScope,
        agent: &AgentRecord,
    ) -> Result<AgentView, RuntimeError> {
        let definition = self
            .load_agent_version(scope, &agent.agent_id, agent.definition_version)?
            .map(|version| Self::definition_view(&version));
        let mut step_versions = Vec::new();
        for digest in [&agent.step_digest, &agent.previous_step_digest]
            .into_iter()
            .flatten()
        {
            if let Some(view) = self.step_view_from_record(scope, digest) {
                step_versions.push(view);
            }
        }
        let mut open_workstacks = Vec::new();
        if let Ok(rows) = self.core().orchestration_list(
            scope,
            AGENT_DOMAIN,
            "workstack:",
            None,
            64,
        ) {
            for (_, record) in rows {
                if let Ok(ws) = serde_json::from_value::<WorkstackRecord>(record.value) {
                    if ws.lead_agent_id.as_deref() == Some(agent.agent_id.as_str())
                        || ws.agents_asked.iter().any(|id| id == &agent.agent_id)
                    {
                        if !ws.is_terminal() {
                            open_workstacks.push(self.summarize(&ws));
                        }
                    }
                }
            }
        }
        let (step_goals_digest, step_goals_summary) = match &agent.step_goals {
            Some(value) => (
                value
                    .get("digest")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                value
                    .get("goals")
                    .and_then(|g| g.get("intent"))
                    .and_then(Value::as_str)
                    .map(|s| s.chars().take(240).collect::<String>()),
            ),
            None => (None, None),
        };
        Ok(AgentView {
            agent_id: agent.agent_id.clone(),
            components: agent.components.clone(),
            role: agent.role.clone(),
            status: agent.status,
            definition_version: agent.definition_version,
            step_digest: agent.step_digest.clone(),
            previous_step_digest: agent.previous_step_digest.clone(),
            revision: agent.revision,
            measured_results: agent.results.clone(),
            origin: agent.origin.clone(),
            held_version: agent.held_version,
            open_request_count: agent.open_request_count,
            notes_revision: agent.notes_revision,
            study_notes: agent.notes.clone(),
            step_goals_digest,
            step_goals_summary,
            last_input_digest: agent.last_input_digest.clone(),
            last_actions: agent.last_actions.clone(),
            open_workstacks,
            definition,
            step_versions,
            updated_at_unix_ms: agent.updated_at_unix_ms,
        })
    }

    fn append_activity(
        &self,
        ctx: &BackendContext<'_>,
        agent_id: &str,
        kind: AgentActivityKind,
        status: &str,
        draft: ActivityDraft,
    ) -> Result<(), RuntimeError> {
        let scope = private_scope(ctx);
        let Some(record) = self.load_agent_record_envelope(&scope, agent_id)? else {
            return Ok(());
        };
        let mut agent: AgentRecord = serde_json::from_value(record.value.clone())
            .map_err(|e| RuntimeError::before_effect(e.into()))?;
        let sequence = agent.next_activity_sequence;
        agent.next_activity_sequence = sequence
            .checked_add(1)
            .ok_or_else(|| refused("activity sequence exhausted"))?;
        agent.revision = agent
            .revision
            .checked_add(1)
            .ok_or_else(|| refused("agent revision exhausted"))?;
        agent.updated_at_unix_ms = now_ms();
        agent.validate().map_err(RuntimeError::before_effect)?;
        let created_at = chrono::Utc::now().to_rfc3339();
        let detail = if serde_json::to_vec(&draft.detail).map(|b| b.len()).unwrap_or(usize::MAX) > 4096 {
            json!({"truncated": true})
        } else {
            draft.detail
        };
        let activity = AgentActivityRecord {
            agent_id: agent_id.to_owned(),
            sequence,
            kind,
            workstack_id: draft.workstack_id,
            run_id: draft.run_id,
            task_id: draft.task_id,
            message_id: draft.message_id,
            operation_id: draft.operation_id,
            step_digest: draft.step_digest,
            input_digest: draft.input_digest,
            status: status.to_owned(),
            detail,
            created_at: created_at.clone(),
        };
        activity.validate().map_err(RuntimeError::before_effect)?;
        let writer = self
            .core()
            .orchestration_writer(ctx.operation, AGENT_DOMAIN, &agent_activity_key(agent_id, sequence))
            .map_err(RuntimeError::before_effect)?;
        let updates = vec![
            OrchestrationRecordUpdate {
                key: agent_activity_key(agent_id, sequence),
                expected_revision: None,
                value: serde_json::to_value(&activity)
                    .map_err(|e| RuntimeError::before_effect(e.into()))?,
            },
            OrchestrationRecordUpdate {
                key: agent_key(agent_id),
                expected_revision: Some(record.revision),
                value: serde_json::to_value(&agent)
                    .map_err(|e| RuntimeError::before_effect(e.into()))?,
            },
        ];
        self.core()
            .orchestration_cas_records(&writer, updates)
            .map_err(RuntimeError::before_effect)?;
        // Mirror the same safe row into the existing Cozo orchestration
        // store. Core remains authoritative; a mirror failure is logged.
        let row = op_cozo_store::AgentActivityRow {
            scope: op_cozo_store::OrchestrationScope {
                principal_id: ctx.caller.principal_id.clone(),
                session_id: ctx.caller.session_id.clone(),
                session_genesis: ctx.caller.session_genesis.clone(),
            },
            agent_id: agent_id.to_owned(),
            sequence,
            kind: kind.as_str().to_owned(),
            workstack_id: activity.workstack_id.clone(),
            run_id: activity.run_id.clone(),
            task_id: activity.task_id.clone(),
            message_id: activity.message_id.clone(),
            operation_id: activity.operation_id.clone(),
            step_digest: activity.step_digest.clone(),
            input_digest: activity.input_digest.clone(),
            status: activity.status.clone(),
            detail: activity.detail.clone(),
            created_at,
        };
        let store = self.runtime.chat().episode_store();
        let key = format!(
            "{:p}:{}:{}:{}",
            Arc::as_ptr(&store),
            row.scope.principal_id,
            row.scope.session_id,
            row.scope.session_genesis
        );
        let store_ready = {
            static READY: std::sync::OnceLock<std::sync::Mutex<BTreeSet<String>>> =
                std::sync::OnceLock::new();
            let ready = READY.get_or_init(|| std::sync::Mutex::new(BTreeSet::new()));
            let mut guard = ready.lock().unwrap_or_else(|poison| poison.into_inner());
            if guard.contains(&key) {
                true
            } else if store.initialize_orchestration_store().is_ok() {
                guard.insert(key.clone());
                true
            } else {
                false
            }
        };
        let result = if store_ready {
            store.append_agent_activity(&row)
        } else {
            store
                .initialize_orchestration_store()
                .and_then(|_| store.append_agent_activity(&row))
        };
        if let Err(error) = result {
            tracing::warn!(agent_id = %agent_id, %error, "agent activity Cozo mirror failed; core record retained");
        }
        Ok(())
    }

    fn activity_from_row(row: op_cozo_store::AgentActivityRow) -> AgentActivityRecord {
        AgentActivityRecord {
            agent_id: row.agent_id,
            sequence: row.sequence,
            kind: AgentActivityKind::parse(&row.kind),
            workstack_id: row.workstack_id,
            run_id: row.run_id,
            task_id: row.task_id,
            message_id: row.message_id,
            operation_id: row.operation_id,
            step_digest: row.step_digest,
            input_digest: row.input_digest,
            status: row.status,
            detail: row.detail,
            created_at: row.created_at,
        }
    }

    fn activity_scope(caller: &crate::runtime::VerifiedCaller) -> op_cozo_store::OrchestrationScope {
        op_cozo_store::OrchestrationScope {
            principal_id: caller.principal_id.clone(),
            session_id: caller.session_id.clone(),
            session_genesis: caller.session_genesis.clone(),
        }
    }

    /// The newest activity rows of an agent, oldest first.
    fn recent_activity(&self, scope: &StateScope, agent: &AgentRecord) -> Vec<Value> {
        let after = agent
            .next_activity_sequence
            .checked_sub(257)
            .map(|sequence| agent_activity_key(&agent.agent_id, sequence));
        self.core()
            .orchestration_list(
                scope,
                AGENT_DOMAIN,
                &format!("agent_activity:{}:", agent.agent_id),
                after.as_deref(),
                256,
            )
            .unwrap_or_default()
            .into_iter()
            .map(|(_, record)| record.value)
            .collect()
    }

    fn deliver_reply_action(
        &self,
        ctx: &BackendContext<'_>,
        agent_id: &str,
        workstack: &WorkstackRecord,
        parent: &MessageRecord,
        action: &step::StepAction,
        ordered: &step::OrderedFacts,
    ) -> Result<bool, RuntimeError> {
        let scope = private_scope(ctx);
        let target_id = if action.target != 0 {
            match ordered.binding(action.target) {
                Some(step::FactBinding::Agent { agent_id, .. }) => Some(agent_id.clone()),
                _ => None,
            }
        } else {
            None
        }
        .or_else(|| self.asker_of(&scope, parent));
        let target_record = match &target_id {
            Some(id) => self.load_agent_record_envelope(&scope, id)?,
            None => None,
        };
        // The one who asked is no agent: this is the answer to the request.
        let (Some(target_id), Some(target_record)) = (target_id, target_record) else {
            return Ok(false);
        };
        let mut target: AgentRecord = serde_json::from_value(target_record.value.clone())
            .map_err(|e| RuntimeError::before_effect(e.into()))?;
        let sequence = target.next_message_sequence;
        target.next_message_sequence = sequence
            .checked_add(1)
            .ok_or_else(|| refused("message sequence exhausted"))?;
        target.revision = target
            .revision
            .checked_add(1)
            .ok_or_else(|| refused("agent revision exhausted"))?;
        target.updated_at_unix_ms = now_ms();
        target.validate().map_err(RuntimeError::before_effect)?;
        let satisfied: Vec<String> = workstack
            .evidence
            .iter()
            .filter(|e| e.satisfied)
            .map(|e| e.reference.clone())
            .collect();
        let missing: Vec<String> = workstack
            .evidence
            .iter()
            .filter(|e| !e.satisfied)
            .map(|e| e.reference.clone())
            .collect();
        let payload = json!({
            "result": workstack.result.clone(),
            "evidence": workstack.evidence.clone(),
            "missing_evidence": missing.clone(),
        });
        let reply = MessageRecord {
            message_id: format!("message:{}:{}", target.agent_id, sequence),
            agent_id: target.agent_id.clone(),
            sequence,
            sender: agent_id.to_owned(),
            kind: AgentMessageKind::Reply,
            workstack_id: Some(workstack.workstack_id.clone()),
            root_id: Some(workstack.root_id.clone()),
            budget_share: parent.budget_share.clone(),
            scope: parent.scope.clone(),
            evidence_wanted: Vec::new(),
            text_ref: None,
            payload,
            reply_to: Some(parent.message_id.clone()),
            receipts: satisfied,
            missing_evidence: missing,
            depth: parent.depth,
            read: false,
            created_at_unix_ms: now_ms(),
            revision: 1,
        };
        reply.validate().map_err(RuntimeError::before_effect)?;
        let writer = self
            .core()
            .orchestration_writer(ctx.operation, AGENT_DOMAIN, &message_key(&reply.agent_id, sequence))
            .map_err(RuntimeError::before_effect)?;
        let updates = vec![
            OrchestrationRecordUpdate {
                key: message_key(&reply.agent_id, sequence),
                expected_revision: None,
                value: serde_json::to_value(&reply)
                    .map_err(|e| RuntimeError::before_effect(e.into()))?,
            },
            OrchestrationRecordUpdate {
                key: agent_key(&target.agent_id),
                expected_revision: Some(target_record.revision),
                value: serde_json::to_value(&target)
                    .map_err(|e| RuntimeError::before_effect(e.into()))?,
            },
        ];
        self.core()
            .orchestration_cas_records(&writer, updates)
            .map_err(RuntimeError::before_effect)?;
        let draft = ActivityDraft {
            workstack_id: Some(workstack.workstack_id.clone()),
            message_id: Some(reply.message_id),
            detail: json!({
                "target_agent_id": target_id,
                "receipts": reply.receipts.len(),
                "missing_evidence": reply.missing_evidence.len(),
            }),
            ..ActivityDraft::default()
        };
        let _ = self.append_activity(
            ctx,
            agent_id,
            AgentActivityKind::ReplyDelivered,
            "delivered",
            draft,
        );
        Ok(true)
    }

    fn executor_role_for_agent(role: &str) -> Option<CanonicalExecutorRole> {
        match role {
            "builder" => Some(CanonicalExecutorRole::Builder),
            "researcher" => Some(CanonicalExecutorRole::Researcher),
            "sdk-executor" => Some(CanonicalExecutorRole::SdkExecutor),
            other => CanonicalExecutorRole::parse(other),
        }
    }

    async fn call_via_fuse(
        &self,
        ctx: &BackendContext<'_>,
        agent_id: &str,
        agent_role: &str,
        workstack: &WorkstackRecord,
        plugin: &str,
        method: &str,
        arguments: Value,
    ) -> Result<(Value, MethodExecutionReceipt), RuntimeError> {
        let role = Self::executor_role_for_agent(agent_role).ok_or_else(|| {
            RuntimeError::review(
                "agent role has no approved execution role binding for this action",
            )
        })?;
        self.call_via_fuse_as(
            ctx,
            agent_id,
            agent_role,
            role,
            workstack,
            plugin,
            method,
            arguments,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn call_via_fuse_as(
        &self,
        ctx: &BackendContext<'_>,
        agent_id: &str,
        agent_role: &str,
        role: CanonicalExecutorRole,
        workstack: &WorkstackRecord,
        plugin: &str,
        method: &str,
        arguments: Value,
    ) -> Result<(Value, MethodExecutionReceipt), RuntimeError> {
        self.call_via_fuse_as_pinned(ctx, agent_id, agent_role, role, workstack, plugin, method, arguments, None).await
    }

    #[allow(clippy::too_many_arguments)]
    async fn call_via_fuse_as_pinned(
        &self, ctx: &BackendContext<'_>, agent_id: &str, agent_role: &str, role: CanonicalExecutorRole,
        workstack: &WorkstackRecord, plugin: &str, method: &str, arguments: Value, expected_binding_revision: Option<u64>,
    ) -> Result<(Value, MethodExecutionReceipt), RuntimeError> {
        let intent = ResolveExecutorInput {
            role,
            plugin_id: plugin.to_owned(),
            method: method.to_owned(),
            project_id: workstack.intent.project_id.clone(),
            resources: workstack.intent.resources.clone(),
            read_only: workstack.intent.read_only,
            budget: workstack.intent.budget.clone(),
        };
        let mut resolved =
            crate::runtime_execution_delegation::resolve_binding(self.runtime, ctx.caller, &intent)
                .await?;
        let operation_id = Uuid::new_v4();
        if expected_binding_revision.is_some_and(|revision| revision != resolved.binding.revision) {
            return Err(RuntimeError::denied("agent executor revision changed before dispatch"));
        }
        if !resolved.binding.role.disclose_result {
            return Err(RuntimeError::denied("bound executor may not disclose this result"));
        }
        specialist::check_operation_policy(
            self, ctx, workstack, plugin, method, &resolved.operation, resolved.binding.revision,
        )?;
        let arguments = specialist::bind_arguments(
            plugin, method, arguments, operation_id, &resolved.executor.session_id,
        )?;
        let binding_digest = BridgeCore::method_value_digest(
            &serde_json::to_value(&resolved.binding)
                .map_err(|error| RuntimeError::before_effect(error.into()))?,
        )
        .map_err(RuntimeError::before_effect)?;
        let arguments_digest = BridgeCore::method_value_digest(&arguments)
            .map_err(RuntimeError::before_effect)?;
        let task_id = format!("task:{}", operation_id);
        let attempt_id = format!("attempt:{}", operation_id);
        let attribution = DelegationAttribution {
            requestor_principal_id: ctx.caller.principal_id.clone(),
            requestor_session_id: ctx.caller.session_id.clone(),
            requestor_session_genesis: ctx.caller.session_genesis.clone(),
            executor_principal_id: resolved.executor.principal_id.clone(),
            executor_session_id: resolved.executor.session_id.clone(),
            executor_session_genesis: resolved.executor.session_genesis.clone(),
            policy_id: resolved.binding.role.role_id.clone(),
            policy_revision: resolved.binding.revision,
            run_id: workstack.workstack_id.clone(),
            task_id: task_id.clone(),
            attempt_id: attempt_id.clone(),
            root_id: workstack.root_id.clone(),
            agent_id: Some(agent_id.to_owned()),
        };
        let checkpoint = CallCheckpoint {
            policy: CheckpointPolicy::DeterministicOnly,
            class: CallClass::Ordinary,
            native_agent_alias: resolved.binding.role.inference.as_ref().map(|i| i.agent_alias.clone()),
            attribution: attribution.clone(),
            owner: Arc::new(AgentOperationCheckpoint {
                requestor: ctx.caller.clone(),
                intent: intent.clone(),
                operation: resolved.operation.clone(),
                inference: resolved.binding.role.inference.as_ref().filter(|i| i.operation == resolved.operation).cloned(),
                binding_digest,
                child_operation_id: operation_id,
                arguments_digest,
                executor_principal_id: resolved.executor.principal_id.clone(),
                executor_session_id: resolved.executor.session_id.clone(),
                executor_session_genesis: resolved.executor.session_genesis.clone(),
                attribution,
            }),
        };
        // Search is initiated by a cognitive mutation. Its own agent activity
        // belongs to the mounted agents.search_step, not to that caller.
        if ctx.checkpoint_target.plugin_id == "cognitive"
            && matches!(ctx.checkpoint_target.method.as_str(), "search" | "search_outcome")
            && (plugin, method) == ("agents", "search_step")
            && agent_id == "search" && role == CanonicalExecutorRole::Builder
        {
            resolved.executor.set_parent_operation_id(ctx.operation_id);
            let completed = ctx.await_mounted_callback(ctx.runtime.invoke_fuse_with_checkpoint(
                &resolved.executor, plugin, method, arguments, operation_id, checkpoint,
            )).await??;
            return Ok((completed.result, completed.receipt));
        }
        let bound = ActivityDraft {
            workstack_id: Some(workstack.workstack_id.clone()),
            task_id: Some(task_id),
            operation_id: Some(operation_id.to_string()),
            detail: json!({
                "phase": "operation_bound",
                "plugin": plugin,
                "method": method,
                "role": agent_role,
            }),
            ..ActivityDraft::default()
        };
        self.append_activity(
            ctx,
            agent_id,
            AgentActivityKind::OperationBound,
            "bound",
            bound,
        )?;
        let dispatched = ActivityDraft {
            workstack_id: Some(workstack.workstack_id.clone()),
            operation_id: Some(operation_id.to_string()),
            detail: json!({"phase": "call_dispatched", "plugin": plugin, "method": method}),
            ..ActivityDraft::default()
        };
        let _ = self.append_activity(
            ctx,
            agent_id,
            AgentActivityKind::CallDispatched,
            "dispatched",
            dispatched,
        );
        match ctx.await_mounted_callback(ctx.runtime.invoke_fuse_with_checkpoint(
            &resolved.executor, plugin, method, arguments, operation_id, checkpoint,
        )).await?
        {
            Ok(completed) => {
                let receipt = completed.receipt;
                let outcome = ActivityDraft {
                    workstack_id: Some(workstack.workstack_id.clone()),
                    operation_id: Some(operation_id.to_string()),
                    detail: json!({
                        "phase": "call_receipt_linked",
                        "plugin": plugin,
                        "method": method,
                        "event_id": receipt.event_id,
                        "terminal_event_id": receipt.terminal_event_id,
                        "success": receipt.success,
                    }),
                    ..ActivityDraft::default()
                };
                let _ = self.append_activity(
                    ctx,
                    agent_id,
                    AgentActivityKind::CallReceiptLinked,
                    if receipt.success { "succeeded" } else { "domain_failed" },
                    outcome,
                );
                Ok((completed.result, receipt))
            }
            Err(error) => {
                let status = if error.is_denied() { "denied" } else { "outcome_unknown" };
                let outcome = ActivityDraft {
                    workstack_id: Some(workstack.workstack_id.clone()),
                    operation_id: Some(operation_id.to_string()),
                    detail: json!({"phase": "call_outcome", "status": status, "plugin": plugin, "method": method}),
                    ..ActivityDraft::default()
                };
                let _ = self.append_activity(ctx, agent_id, AgentActivityKind::CallOutcome, status, outcome);
                Err(error)
            }
        }
    }

    fn discover_live_components(&self) -> Vec<LiveComponent> {
        let mut out = Vec::new();
        for plugin in self.runtime.catalog().plugins() {
            if plugin.id.is_empty() || plugin.schema_hash.is_empty() {
                continue;
            }
            out.push(LiveComponent {
                component_id: format!("plugin:{}", plugin.id),
                kind: "plugin".into(),
                digest: plugin.schema_hash.clone(),
                source_readable: plugin.sealed_schema_json.is_some(),
                modules: None,
                description: plugin.description.clone(),
                locator: format!("sealed:plugin:{}", plugin.id),
            });
        }
        out.extend(source_components());
        out.sort_by(|a, b| a.component_id.cmp(&b.component_id));
        out
    }

    fn component_specialist_id(component: &LiveComponent) -> String {
        let mut slug = String::new();
        for ch in component.component_id.chars() {
            if ch.is_ascii_alphanumeric() {
                slug.push(ch.to_ascii_lowercase());
            } else if !slug.ends_with('_') {
                slug.push('_');
            }
            if slug.len() >= 96 {
                break;
            }
        }
        slug.trim_matches('_').to_owned()
    }

    /// The owner of a component. One that exists and has no owner yet gets its
    /// specialist now, on the first request that needs it.
    fn ensure_owner(
        &self,
        ctx: &BackendContext<'_>,
        component_id: &str,
    ) -> Result<Option<String>, RuntimeError> {
        if let Some(agent_id) = self.owner_of(&private_scope(ctx), component_id)? {
            self.refresh_specialist(ctx, &agent_id)?;
            return Ok(Some(agent_id));
        }
        let Some(component) = self
            .discover_live_components()
            .into_iter()
            .find(|component| component.component_id == component_id)
        else {
            return Ok(None);
        };
        let Some(agent_id) = self.create_component_specialist(ctx, &component)? else {
            return Ok(None);
        };
        let draft = ActivityDraft {
            workstack_id: None,
            detail: json!({
                "component_id": component.component_id,
                "agent_id": agent_id,
                "digest": component.digest,
                "kind": component.kind,
            }),
            ..ActivityDraft::default()
        };
        let _ = self.append_activity(
            ctx,
            &agent_id,
            AgentActivityKind::OwnershipChanged,
            "owned",
            draft,
        );
        Ok(Some(agent_id))
    }

    /// Tell existing specialists what changed or went away. It creates none:
    /// `ensure_owner` does, when a request first needs one.
    pub(crate) async fn sync_component_owners(
        &self,
        ctx: &BackendContext<'_>,
    ) -> Result<BackendOutcome, RuntimeError> {
        let scope = private_scope(ctx);
        let live = self.owned_components(&scope)?;
        let mut existing = BTreeMap::new();
        loop {
            let after = existing.last_key_value().map(|(key, _): (&String, _)| key.as_str());
            let batch = self.core().orchestration_list(&scope, AGENT_DOMAIN, "owner:", after, 256)?;
            let last = batch.len() < 256;
            existing.extend(batch);
            if last { break }
        }
        let mut output = ComponentSyncOutput {
            scanned: live.len() as u64,
            created: 0,
            changed: 0,
            retired: 0,
            skipped_unreadable: 0,
        };
        let mut live_ids = BTreeSet::new();
        for component in &live {
            live_ids.insert(component.component_id.clone());
            let key = owner_key(&component.component_id);
            if let Some(record) = existing.get(&key) {
                let agent_id = record
                    .value
                    .get("agent_id")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned();
                let old_digest = record
                    .value
                    .get("digest")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned();
                if old_digest != component.digest && !agent_id.is_empty() && record.value["retired"] != true {
                    self.enqueue_component_event(ctx, &agent_id, AgentMessageKind::ComponentChanged,
                        key, record.revision, json!({
                            "component_id": component.component_id,
                            "agent_id": agent_id,
                            "kind": component.kind,
                            "digest": component.digest,
                            "locator": component.locator,
                            "module_roots": record.value["module_roots"],
                            "source_readable": component.source_readable,
                            "retired": false,
                            "pending_handover": false,
                            "updated_at_unix_ms": now_ms(),
                        }))?;
                    output.changed += 1;
                }
                continue;
            }
            if !component.source_readable {
                output.skipped_unreadable += 1;
            }
        }
        let mut handovers = BTreeMap::new();
        for (key, record) in &existing {
            let component_id = key.strip_prefix("owner:").unwrap_or(key).to_owned();
            if live_ids.contains(&component_id) && record.value["pending_handover"] != true {
                continue;
            }
            let agent_id = record
                .value
                .get("agent_id")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            if agent_id.is_empty() { continue }
            if record.value["pending_handover"] == true {
                handovers.insert(agent_id, component_id);
                continue;
            }
            if record.value["retired"] == true { continue }
            self.enqueue_component_event(ctx, &agent_id, AgentMessageKind::ComponentGone,
                key.clone(), record.revision, json!({
                    "component_id": component_id,
                    "agent_id": agent_id,
                    "kind": record.value["kind"],
                    "digest": record.value["digest"],
                    "source_readable": false,
                    "retired": true,
                    "pending_handover": true,
                    "replacement_agent_id": record.value["replacement_agent_id"],
                    "module_roots": record.value["module_roots"],
                    "updated_at_unix_ms": now_ms(),
                }))?;
            handovers.insert(agent_id, component_id);
        }
        for (agent_id, component_id) in handovers {
            if self.return_open_workstacks_for_retired(ctx, &agent_id, &component_id)? {
                output.retired += 1;
            }
        }
        let output = serde_json::to_value(&output)
            .map_err(|e| RuntimeError::before_effect(e.into()))?;
        Ok(BackendOutcome {
            result: output,
            state: BackendStateUpdate::Unchanged,
            scope: ctx.caller.private_scope(),
            additional: Vec::new(),
            guard: None,
        })
    }

    fn create_agent_bundle(
        &self,
        operation: &MethodOperation,
        agent: &AgentRecord,
        version: &AgentVersion,
        component: Option<(&str, &str, &str, bool)>,
        extra: Vec<OrchestrationRecordUpdate>,
    ) -> Result<(), RuntimeError> {
        let writer = self
            .core()
            .orchestration_writer(operation, AGENT_DOMAIN, &agent_key(&agent.agent_id))
            .map_err(RuntimeError::before_effect)?;
        let mut updates = vec![
            OrchestrationRecordUpdate {
                key: agent_key(&agent.agent_id),
                expected_revision: None,
                value: serde_json::to_value(agent)
                    .map_err(|error| RuntimeError::before_effect(error.into()))?,
            },
            OrchestrationRecordUpdate {
                key: agent_version_key(&agent.agent_id, version.version),
                expected_revision: None,
                value: serde_json::to_value(version)
                    .map_err(|error| RuntimeError::before_effect(error.into()))?,
            },
        ];
        updates.extend(extra);
        if let Some((component_id, digest, kind, source_readable)) = component {
            updates.push(OrchestrationRecordUpdate {
                key: owner_key(component_id),
                expected_revision: None,
                value: json!({
                    "component_id": component_id,
                    "agent_id": agent.agent_id.clone(),
                    "kind": kind,
                    "digest": digest,
                    "source_readable": source_readable,
                    "retired": false,
                    "pending_handover": false,
                    "updated_at_unix_ms": now_ms(),
                }),
            });
        }
        self.core()
            .orchestration_cas_records(&writer, updates)
            .map(|_| ())
            .map_err(RuntimeError::before_effect)
    }

    fn ensure_builtins_if_agent(
        &self,
        operation: &MethodOperation,
        agent_id: &str,
    ) -> Result<(), RuntimeError> {
        let scope = operation.owner().clone();
        if let Some(record) = self.load_agent_record_envelope(&scope, agent_id)? {
            let _ = record;
            return Ok(());
        }
        if let Some((agent, version)) = self.builtin_bundle(agent_id)? {
            self.create_agent_bundle(operation, &agent, &version, None, Vec::new())?;
        }
        Ok(())
    }

    fn message_by_id(&self, scope: &StateScope, message_id: &str) -> Option<MessageRecord> {
        let (agent_id, sequence) = message_id.strip_prefix("message:")?.rsplit_once(':')?;
        let record = self
            .core()
            .orchestration_get(scope, AGENT_DOMAIN, &message_key(agent_id, sequence.parse().ok()?))
            .ok()??;
        serde_json::from_value(record.value).ok()
    }

    /// Who waits for the answer to a message. A reply closes the ask it
    /// answers, so what follows from it goes to whoever sent the message that
    /// led to that ask.
    fn asker_of(&self, scope: &StateScope, message: &MessageRecord) -> Option<String> {
        if message.kind != AgentMessageKind::Reply {
            return Some(message.sender.clone());
        }
        let ask = self.message_by_id(scope, message.reply_to.as_deref()?)?;
        let cause = self.message_by_id(scope, ask.reply_to.as_deref()?)?;
        Some(cause.sender)
    }

    fn finish_workstack(
        &self,
        ctx: &BackendContext<'_>,
        workstack: &mut WorkstackRecord,
    ) -> Result<(), RuntimeError> {
        let mut finished = workstack.clone();
        finished.lifecycle = WorkstackLifecycle::Satisfied;
        finished.result.get_or_insert_with(|| WorkstackResult {
            outcome: "satisfied".into(),
            summary: "evidence satisfied".into(),
            receipt_refs: Vec::new(),
            reasoning_unverified: false,
        });
        finished.revision = finished
            .revision
            .checked_add(1)
            .ok_or_else(|| refused("workstack revision exhausted"))?;
        finished.updated_at_unix_ms = now_ms();
        finished.validate().map_err(RuntimeError::before_effect)?;
        let writer = self
            .core()
            .orchestration_writer(ctx.operation, AGENT_DOMAIN, &workstack_key(&finished.workstack_id))
            .map_err(RuntimeError::before_effect)?;
        self.core()
            .orchestration_cas(
                &writer,
                Some(workstack.revision),
                serde_json::to_value(&finished).map_err(|e| RuntimeError::before_effect(e.into()))?,
            )
            .map_err(RuntimeError::before_effect)?;
        *workstack = finished;
        Ok(())
    }

    async fn process_queued_message(
        &self,
        ctx: &BackendContext<'_>,
        agent: &AgentRecord,
        message: &MessageRecord,
        workstack: &WorkstackRecord,
    ) -> Result<Option<WorkstackRecord>, RuntimeError> {
        let scope = private_scope(ctx);
        let step_digest = agent
            .step_digest
            .clone()
            .unwrap_or_else(|| runtime_step::BASE_STEP_DIGEST.to_owned());
        let launcher = StepLauncher::default();
        let admitted = match runtime_step::load_admitted_step(self.runtime, &step_digest) {
            Ok(admitted) => admitted,
            Err(error) => {
                let draft = ActivityDraft {
                    workstack_id: Some(workstack.workstack_id.clone()),
                    message_id: Some(message.message_id.clone()),
                    step_digest: Some(step_digest.clone()),
                    detail: json!({"error": "step_gate_unavailable"}),
                    ..ActivityDraft::default()
                };
                let _ = self.append_activity(
                    ctx,
                    &agent.agent_id,
                    AgentActivityKind::StepGateRefused,
                    "refused",
                    draft,
                );
                if improvement::is_step_fault(error.message()) {
                    self.record_turn(ctx, &agent.agent_id, &step_digest, Turn::Refused)?;
                }
                return Err(error);
            }
        };
        let state_record = self
            .core()
            .orchestration_get(&scope, AGENT_DOMAIN, &agent_state_key(&agent.agent_id))
            .map_err(RuntimeError::before_effect)?;
        let (state_revision, state_bytes) = match state_record.as_ref() {
            Some(record) => {
                let state: AgentState = serde_json::from_value(record.value.clone())
                    .map_err(|error| RuntimeError::before_effect(error.into()))?;
                state.validate().map_err(RuntimeError::before_effect)?;
                let bytes = decode_hex_exact(&state.state_hex, AGENT_STATE_BYTES)?;
                (Some(record.revision), bytes)
            }
            None => (None, StepState::default().encode().map_err(|e| RuntimeError::before_effect(anyhow::anyhow!(e)))?.to_vec()),
        };
        let state_view = StepState::decode(&state_bytes)
            .map_err(|e| RuntimeError::before_effect(anyhow::anyhow!(e)))?;

        let now = now_ms();
        let budget = message.budget_share.as_ref().unwrap_or(&workstack.budget);
        if !workstack.budget.contains(budget) || budget.deadline_unix_ms <= now {
            return Err(refused("agent message exceeds its parent allocation"));
        }
        let mut facts = FactsBuilder::new(now, budget, budget.max_cost_microunits);
        facts.set_depth(message.depth);
        let retry = coordination::offer_failure(&mut facts, workstack, message)?;
        let coordinating = !retry && self.offer_coordination(ctx, agent, workstack, &mut facts, now).await?;
        let ordinary = !retry && !coordinating;
        let component = workstack.component_id.as_ref().filter(|id| agent.components.contains(id))
            .or_else(|| agent.components.first());
        let needs_study = if ordinary && let Some(component) = component {
            !self.study_ready(ctx, agent, workstack, component).await?
        } else { false };
        let workstack_handle = facts
            .offer_workstack(
                workstack.workstack_id.clone(),
                workstack.budget.deadline_unix_ms,
                workstack.budget.deadline_unix_ms <= now,
                needs_study,
                workstack.expansion_count.into(),
            )
            .map_err(|e| RuntimeError::before_effect(anyhow::anyhow!(e)))?;
        let component_handle = if ordinary && let Some(component) = &workstack.component_id {
            Some(
                facts
                    .offer_component(
                        component.clone(),
                        agent.components.iter().any(|c| c == component),
                        needs_study,
                    )
                    .map_err(|e| RuntimeError::before_effect(anyhow::anyhow!(e)))?,
            )
        } else {
            None
        };
        let owner_handle = if ordinary && let Some(component) = &workstack.component_id {
            if let Some(owner) = self.owner_of(&scope, component)? {
                if owner != agent.agent_id {
                    Some(self.offer_agent_status(&scope, &owner, &mut facts, now)?)
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        };
        let mut evidence_mask = 0u64;
        let mut all_satisfied = true;
        for (index, evidence) in coordination::evidence(workstack, &agent.agent_id).enumerate() {
            if index >= 32 { return Err(RuntimeError::review("too many evidence items for this step")) }
            if evidence.satisfied { evidence_mask |= 1 << index; } else { all_satisfied = false; }
            facts.offer_evidence(evidence.reference.clone(), evidence.satisfied)
                .map_err(|e| RuntimeError::before_effect(anyhow::anyhow!(e)))?;
        }
        let (mut granted, validation_handle) = if ordinary {
            self.offer_operations(ctx, agent, workstack, message, &mut facts).await?
        } else { (BTreeSet::new(), None) };
        let workflow = message.payload.get("workflow_id").and_then(Value::as_str).filter(|_| ordinary);
        if let Some(id) = workflow
            && workstack.workflow_refs.is_empty()
            && message.payload["workflow_version"].as_u64().is_some()
        {
            ctx.runtime.authorize_nested(ctx.caller, "workflows", "run_workflow").await?;
            facts.offer_workflow(id).map_err(|e| RuntimeError::before_effect(e.into()))?;
        }
        let split_merge_allowed = ordinary && workstack.coordination.is_none()
            && message.kind == AgentMessageKind::Request && message.depth == 0 && !message.read
            && workstack.lifecycle == WorkstackLifecycle::Led && workstack.result.is_none()
            && workstack.ask_refs.is_empty() && workstack.evidence.is_empty() && workstack.workflow_refs.is_empty()
            && workflow.is_none() && message.payload.get("operation").is_none()
            && agent.status == AgentStatus::Active && !agent.components.is_empty()
            && self.offer_succession(&scope, agent, &mut facts)?;
        if ordinary && granted.is_empty() && workflow.is_none()
            && message.payload.get("operation_pin").is_none() && !message.payload["run_id"].is_string()
            && (workstack.result.is_none() || workstack.coordination.is_some()) && self.thinker(ctx, agent).await.is_some()
        {
            // Answering is what the request asks for. A step calls only what is
            // owned or requested, so without that mark it never thinks.
            facts
                .offer_operation(THINK.0, THINK.1, "", "", true, true, false)
                .map_err(|e| RuntimeError::before_effect(anyhow::anyhow!(e)))?;
            granted.insert((THINK.0.into(), THINK.1.into()));
        }
        facts.set_evidence_required(evidence_mask);
        recipes::skills::offer(agent, workstack, message, &mut facts).map_err(RuntimeError::before_effect)?;
        self.offer_sequence_observations(ctx, agent, workstack, message, &mut facts)?;
        let ordered = facts.finish();
        let mut message_form = StepMessage {
            form_version: step::STEP_FORM_VERSION,
            kind_code: improvement::message_kind_code(message.kind),
            flags: 0,
            depth: message.depth,
            sender_handle: 0,
            workstack_handle,
            root_handle: workstack_handle,
            sequence: message.sequence,
            budget_cost_microunits: message
                .budget_share
                .as_ref()
                .map_or(workstack.budget.max_cost_microunits, |b| b.max_cost_microunits),
            budget_tool_calls: message
                .budget_share
                .as_ref()
                .map_or(workstack.budget.max_tool_calls, |b| b.max_tool_calls),
            budget_transitions: message
                .budget_share
                .as_ref()
                .map_or(workstack.budget.max_transitions, |b| b.max_transitions),
            deadline_unix_ms: message
                .budget_share
                .as_ref()
                .map_or(workstack.budget.deadline_unix_ms, |b| b.deadline_unix_ms),
            evidence_mask: 0,
            scope_mask: 0,
        };
        if all_satisfied && evidence_mask != 0 {
            message_form.flags |= step::MSG_FLAG_EVIDENCE_SATISFIED;
        }
        // One study for a message; an agent without a component has no source.
        if needs_study && !message.read
        {
            message_form.flags |= step::MSG_FLAG_NEEDS_STUDY;
        }
        if component_handle.is_some() && owner_handle.is_none() {
            message_form.flags |= step::MSG_FLAG_OWNED_COMPONENT;
        }
        let message_bytes = message_form
            .encode()
            .map_err(|e| RuntimeError::before_effect(anyhow::anyhow!(e)))?;
        let state_encoded = StepState::decode(&state_bytes)
            .and_then(|s| s.encode())
            .map_err(|e| RuntimeError::before_effect(anyhow::anyhow!(e)))?;
        let facts_bytes = ordered
            .facts
            .encode()
            .map_err(|e| RuntimeError::before_effect(anyhow::anyhow!(e)))?;
        let input_digest = step::input_digest(&state_encoded, &message_bytes, &facts_bytes)
            .map_err(|e| RuntimeError::before_effect(anyhow::anyhow!(e)))?;
        let inputs = StepInputs {
            state: state_encoded,
            message: message_bytes,
            facts: facts_bytes,
        };
        let started = ActivityDraft {
            workstack_id: Some(workstack.workstack_id.clone()),
            message_id: Some(message.message_id.clone()),
            step_digest: Some(step_digest.clone()),
            input_digest: Some(input_digest.clone()),
            detail: json!({"message_kind": message.kind, "depth": message.depth}),
            ..ActivityDraft::default()
        };
        if let Err(error) = self.append_activity(
            ctx,
            &agent.agent_id,
            AgentActivityKind::StepStarted,
            "started",
            started,
        ) {
            return Err(error);
        }
        let (step_status, out) = match launcher.run(&admitted.bytes, &inputs, None).await {
            Ok(result) => {
                self.record_step_replay(ctx, &agent.agent_id, agent.revision, &inputs);
                result
            }
            Err(error) => {
                let timeout = error.message().contains("timed out");
                let draft = ActivityDraft {
                    workstack_id: Some(workstack.workstack_id.clone()),
                    message_id: Some(message.message_id.clone()),
                    step_digest: Some(step_digest.clone()),
                    input_digest: Some(input_digest.clone()),
                    detail: json!({"error": if timeout { "step_timeout" } else { "step_refused" }}),
                    ..ActivityDraft::default()
                };
                let _ = self.append_activity(
                    ctx,
                    &agent.agent_id,
                    if timeout {
                        AgentActivityKind::StepTimeout
                    } else {
                        AgentActivityKind::StepRefused
                    },
                    if timeout { "timeout" } else { "refused" },
                    draft,
                );
                if improvement::is_step_fault(error.message()) {
                    self.record_turn(ctx, &agent.agent_id, &step_digest, Turn::Refused)?;
                }
                return Err(error);
            }
        };
        let (out_state, out_actions) = StepInputs::decode_outputs(&out)?;
        // An attempt spends money, so it needs the owner's goals and limits.
        let policy = HostStepPolicy {
            granted_operations: granted,
            split_merge_allowed,
            improvement_allowed: !workstack.intent.resources.is_empty()
                && agent.status == AgentStatus::Active && load_step_goals(agent).is_some(),
            ..HostStepPolicy::default()
        };
        let mut answer = match step::validate_answer(&out_state, &out_actions, &ordered, &policy) {
            Ok(answer) => answer,
            Err(error) => {
                let draft = ActivityDraft {
                    workstack_id: Some(workstack.workstack_id.clone()),
                    message_id: Some(message.message_id.clone()),
                    step_digest: Some(step_digest.clone()),
                    input_digest: Some(input_digest.clone()),
                    detail: json!({"error": "step_answer_refused", "reason": error.to_string()}),
                    ..ActivityDraft::default()
                };
                let _ = self.append_activity(
                    ctx,
                    &agent.agent_id,
                    AgentActivityKind::StepMalformed,
                    "refused",
                    draft,
                );
                self.record_turn(ctx, &agent.agent_id, &step_digest, Turn::Refused)?;
                return Err(RuntimeError::before_effect(anyhow::anyhow!(error)));
            }
        };
        if answer.actions.iter().any(|a| a.kind == AgentActionKind::Call && a.secondary != 0)
            || (answer.actions.len() > 1 && answer.actions.iter().any(|a|
                matches!(a.kind, AgentActionKind::Call | AgentActionKind::Run | AgentActionKind::Think | AgentActionKind::Improve | AgentActionKind::Review)))
        {
            return Err(RuntimeError::review("ambiguous effect or unbound operation arguments"));
        }
        coordination::admit(workstack, &agent.agent_id, &answer.actions)?;
        let confirmation = recipes::skills::needs_confirmation(agent, workstack, message, &ordered, &answer.actions)
            .map_err(RuntimeError::before_effect)?
            || answer.actions.iter().any(|action| {
                action.kind == AgentActionKind::Call && Some(action.target) == validation_handle
            });
        if !confirmation {
            recipes::skills::admit(agent, workstack, message, &ordered, &answer.actions).map_err(RuntimeError::before_effect)?;
        }
        for action in &answer.actions {
            if matches!(action.kind, AgentActionKind::Split | AgentActionKind::Merge) {
                let Some(step::FactBinding::Agent {agent_id, allowed:false, ..}) = ordered.binding(action.target)
                    else { return Err(refused("agent succession requires a proposal-only target")) };
                if !split_merge_allowed || answer.actions.len() != 1
                    || (*agent_id == agent.agent_id) != (action.kind == AgentActionKind::Split)
                { return Err(refused("agent succession target invalid")) }
            } else if action.kind == AgentActionKind::Reply &&
                matches!(ordered.binding(action.target), Some(step::FactBinding::Agent {allowed:false, ..}))
            { return Err(refused("proposal-only agent cannot receive a reply")) }
        }
        answer.status = if confirmation { STATUS_NEEDS_REVIEW } else { step_status };
        let new_state = answer.state.clone();
        let new_state_bytes = new_state
            .encode()
            .map_err(|e| RuntimeError::before_effect(anyhow::anyhow!(e)))?;
        let state_digest = sha256_hex(&new_state_bytes);
        // The activity rows above moved the agent record on; build on it as it
        // is now, or this commit conflicts with them.
        let current = self
            .load_agent_record_envelope(&scope, &agent.agent_id)?
            .ok_or_else(|| refused("agent disappeared while its step ran"))?;
        let mut updated_agent: AgentRecord = serde_json::from_value(current.value)
            .map_err(|e| RuntimeError::before_effect(e.into()))?;
        if !updated_agent.accepts_new_messages() || updated_agent.definition_version != agent.definition_version
            || updated_agent.step_digest != agent.step_digest
        {
            return Err(RuntimeError::review("agent changed during its step"));
        }
        updated_agent.revision = updated_agent
            .revision
            .checked_add(1)
            .ok_or_else(|| refused("agent revision exhausted"))?;
        updated_agent.last_input_digest = Some(input_digest.clone());
        updated_agent.last_actions = step::typed_actions(&answer.actions);
        let answered = answer.status != STATUS_DONE
            || answer.actions.iter().any(|action| {
                matches!(
                    action.kind,
                    AgentActionKind::Finish | AgentActionKind::Reply | AgentActionKind::Review
                )
            });
        if answered && matches!(message.kind, AgentMessageKind::Request | AgentMessageKind::Reply) {
            updated_agent.open_request_count = updated_agent.open_request_count.saturating_sub(1);
        }
        updated_agent.updated_at_unix_ms = now;
        updated_agent
            .validate()
            .map_err(RuntimeError::before_effect)?;
        let mut updated_message = message.clone();
        updated_message.read = true;
        updated_message.revision = updated_message
            .revision
            .checked_add(1)
            .ok_or_else(|| refused("message revision exhausted"))?;
        updated_message
            .validate()
            .map_err(RuntimeError::before_effect)?;
        let (mut updated_workstack, mut next_actions, mut pending_reasons) =
            self.plan_step_outcome(workstack, message.kind, &answer.actions, &ordered, answer.status)?;
        if confirmation { pending_reasons = vec!["operation_confirmation_required".into()]; }
        if answer.status == STATUS_DONE { coordination::join(&mut updated_workstack, &answer.actions)?; }
        recipes::skills::remember(&mut updated_workstack, &ordered, &answer.actions);
        updated_workstack.revision = updated_workstack
            .revision
            .checked_add(1)
            .ok_or_else(|| refused("workstack revision exhausted"))?;
        updated_workstack.updated_at_unix_ms = now;
        updated_workstack.pending_reasons = pending_reasons.clone();
        updated_workstack
            .validate()
            .map_err(RuntimeError::before_effect)?;
        let new_state_record = AgentState {
            agent_id: agent.agent_id.clone(),
            form_version: new_state.form_version,
            state_hex: hex_encode(&new_state_bytes),
            digest: state_digest,
            updated_at_unix_ms: now,
        };
        new_state_record
            .validate()
            .map_err(RuntimeError::before_effect)?;
        let writer = self
            .core()
            .orchestration_writer(ctx.operation, AGENT_DOMAIN, &agent_state_key(&agent.agent_id))
            .map_err(RuntimeError::before_effect)?;
        let mut updates = vec![
            inbox::TurnFence::commit(ctx, workstack, &next_actions)?,
            OrchestrationRecordUpdate {
                key: agent_state_key(&agent.agent_id),
                expected_revision: state_revision,
                value: serde_json::to_value(&new_state_record)
                    .map_err(|e| RuntimeError::before_effect(e.into()))?,
            },
            OrchestrationRecordUpdate {
                key: message_key(&agent.agent_id, message.sequence),
                expected_revision: Some(message.revision),
                value: serde_json::to_value(&updated_message)
                    .map_err(|e| RuntimeError::before_effect(e.into()))?,
            },
            OrchestrationRecordUpdate {
                key: agent_key(&agent.agent_id),
                expected_revision: Some(current.revision),
                value: serde_json::to_value(&updated_agent)
                    .map_err(|e| RuntimeError::before_effect(e.into()))?,
            },
            OrchestrationRecordUpdate {
                key: workstack_key(&workstack.workstack_id),
                expected_revision: Some(workstack.revision),
                value: serde_json::to_value(&updated_workstack)
                    .map_err(|e| RuntimeError::before_effect(e.into()))?,
            },
        ];
        if answer.status == STATUS_DONE {
            timer::stage(ctx, &updated_workstack, &updated_message, &answer.actions, &ordered, &mut updates)?;
        }
        if updated_workstack.lifecycle == WorkstackLifecycle::NeedsReview && next_actions.is_empty() {
            updates.push(inbox::pending_checkpoint(&updated_workstack, agent, &updated_message)?);
        }
        self.core()
            .orchestration_cas_records(&writer, updates)
            .map_err(RuntimeError::before_effect)?;
        for (index, action) in answer.actions.iter().enumerate() {
            let accepted = matches!(
                action.kind,
                AgentActionKind::Study
                    | AgentActionKind::Ask
                    | AgentActionKind::Reply
                    | AgentActionKind::Finish
                    | AgentActionKind::Wait
                    | AgentActionKind::Review
                    | AgentActionKind::Call
                    | AgentActionKind::Run
                    | AgentActionKind::Think
                    | AgentActionKind::Improve
                    | AgentActionKind::Find
                    | AgentActionKind::Split
                    | AgentActionKind::Merge
            );
            let draft = ActivityDraft {
                workstack_id: Some(workstack.workstack_id.clone()),
                message_id: Some(message.message_id.clone()),
                step_digest: Some(step_digest.clone()),
                input_digest: Some(input_digest.clone()),
                detail: json!({
                    "action_index": index,
                    "action_kind": action.kind,
                    "target": action.target,
                }),
                ..ActivityDraft::default()
            };
            let _ = self.append_activity(
                ctx,
                &agent.agent_id,
                if accepted {
                    AgentActivityKind::ActionValidated
                } else {
                    AgentActivityKind::ActionRejected
                },
                if accepted { "validated" } else { "unavailable" },
                draft,
            );
        }
        for (kind, status) in [
            (AgentActivityKind::StepCompleted, "completed"),
            (AgentActivityKind::MessageRead, "read"),
        ] {
            let draft = ActivityDraft {
                workstack_id: Some(workstack.workstack_id.clone()),
                message_id: Some(message.message_id.clone()),
                step_digest: Some(step_digest.clone()),
                input_digest: Some(input_digest.clone()),
                detail: json!({
                    "status": status,
                    "action_count": answer.actions.len(),
                    "step_status": step_status,
                }),
                ..ActivityDraft::default()
            };
            let _ = self.append_activity(ctx, &agent.agent_id, kind, status, draft);
        }
        let mut effect_failed = false;
        // Guide actions that need no new effect: owner asks become committed
        // messages before anything can act on them.
        for action in next_actions.drain(..) {
            if action.kind == AgentActionKind::Study {
                self.perform_study_action(
                    ctx,
                    &agent.agent_id,
                    &updated_workstack,
                    &action,
                    &ordered,
                ).await?;
            } else if action.kind == AgentActionKind::Reply {
                let delivered = self.deliver_reply_action(
                    ctx,
                    &agent.agent_id,
                    &updated_workstack,
                    &message,
                    &action,
                    &ordered,
                );
                match delivered {
                    Ok(true) => {}
                    Ok(false)
                        if !updated_workstack.evidence.is_empty()
                            && updated_workstack.evidence.iter().all(|e| e.satisfied) =>
                    {
                        self.finish_workstack(ctx, &mut updated_workstack)?;
                    }
                    Ok(false) => {
                        pending_reasons.push("missing_evidence".into());
                        updated_workstack.lifecycle = WorkstackLifecycle::NeedsReview;
                    }
                    Err(error) => {
                        tracing::warn!(agent_id = %agent.agent_id, %error, "agent reply was not delivered");
                        pending_reasons.push("reply_not_delivered".into());
                        updated_workstack.lifecycle = WorkstackLifecycle::NeedsReview;
                    }
                }
            } else if action.kind == AgentActionKind::Ask {
                if action.target != 0 {
                    if let Some(step::FactBinding::Agent { agent_id: target, allowed, .. }) =
                        ordered.binding(action.target)
                    {
                        if *allowed && target != &agent.agent_id {
                            if updated_workstack.agents_asked.iter().any(|a| a == target) {
                                pending_reasons.push("busy_upstream".into());
                                let _ = self.enqueue_busy_upstream_message(
                                    ctx,
                                    &agent,
                                    &message,
                                    target,
                                );
                            } else if updated_workstack.depth >= MAX_ASK_DEPTH
                                || updated_workstack.expansion_count as u32 >= MAX_ASKS_PER_ROOT
                            {
                                pending_reasons.push("shared_root_limit_refused".into());
                            } else if let Some(agent_target) = self.load_agent(&scope, target)? {
                                if agent_target.accepts_new_messages() {
                                    if let Err(error) = self.enqueue_child_message(
                                        ctx,
                                        &agent_target,
                                        &updated_workstack,
                                        &message,
                                        &action,
                                    ) {
                                        pending_reasons.push("shared_root_budget_unavailable".into());
                                        updated_workstack.lifecycle = WorkstackLifecycle::NeedsReview;
                                        let _ = error;
                                        continue;
                                    }
                                    let draft = ActivityDraft {
                                        workstack_id: Some(updated_workstack.workstack_id.clone()),
                                        message_id: Some(message.message_id.clone()),
                                        detail: json!({"target_agent_id": target, "action": "ask"}),
                                        ..ActivityDraft::default()
                                    };
                                    let _ = self.append_activity(
                                        ctx,
                                        &agent.agent_id,
                                        AgentActivityKind::AskCommitted,
                                        "committed",
                                        draft,
                                    );
                                    // The ask moved the request record on; the
                                    // next ask in this answer builds on it.
                                    if let Some((asked, _)) =
                                        self.load_workstack(&scope, &updated_workstack.workstack_id)?
                                    {
                                        updated_workstack = WorkstackRecord {
                                            lifecycle: updated_workstack.lifecycle,
                                            ..asked
                                        };
                                    }
                                }
                            }
                        }
                    }
                }
            } else if action.kind == AgentActionKind::Find {
                let component = ordered
                    .binding(action.target)
                    .and_then(|binding| match binding {
                        step::FactBinding::Component { component_id, .. } => Some(component_id.clone()),
                        _ => None,
                    })
                    .or_else(|| updated_workstack.component_id.clone());
                let mut found = None;
                if let Some(component) = component.as_deref() {
                    found = self.owner_of(&scope, component)?.and_then(|owner| {
                        self.load_agent(&scope, &owner).ok().flatten().map(|agent| (owner, agent))
                    });
                }
                if let Some((owner, agent)) = found {
                    let draft = ActivityDraft {
                        workstack_id: Some(updated_workstack.workstack_id.clone()),
                        message_id: Some(message.message_id.clone()),
                        detail: json!({
                            "component_id": component,
                            "owner_agent_id": owner,
                            "owner_status": agent.status,
                        }),
                        ..ActivityDraft::default()
                    };
                    let _ = self.append_activity(
                        ctx,
                        &agent.agent_id,
                        AgentActivityKind::ActionValidated,
                        "owner_found",
                        draft,
                    );
                } else {
                    pending_reasons.push("component_owner_not_found".into());
                    updated_workstack.lifecycle = WorkstackLifecycle::NeedsReview;
                }
            } else if matches!(action.kind, AgentActionKind::Split | AgentActionKind::Merge) {
                let marker = action_kind_name(action.kind);
                let result = if action.kind == AgentActionKind::Split {
                    self.perform_split_action(ctx, &agent.agent_id, &updated_workstack, message)
                } else {
                    let Some(step::FactBinding::Agent {agent_id:target, ..}) = ordered.binding(action.target)
                        else { return Err(refused("merge partner unavailable")) };
                    self.perform_merge_action(ctx, &agent.agent_id, target, &updated_workstack, message)
                };
                match result {
                    Ok((true, detail)) => {
                        updated_workstack = self.load_workstack(&scope, &updated_workstack.workstack_id)?
                            .ok_or_else(|| refused("request missing after succession"))?.0;
                        pending_reasons.clone_from(&updated_workstack.pending_reasons);
                        let draft = ActivityDraft {
                            workstack_id: Some(updated_workstack.workstack_id.clone()),
                            message_id: Some(message.message_id.clone()),
                            detail: json!({"action": marker, "detail": detail}),
                            ..ActivityDraft::default()
                        };
                        let _ = self.append_activity(
                            ctx,
                            &agent.agent_id,
                            AgentActivityKind::ActionValidated,
                            "measurement_committed",
                            draft,
                        );
                    }
                    Ok((false, detail)) => {
                        pending_reasons.push(format!("{marker}_measurement_recorded"));
                        updated_workstack.lifecycle = WorkstackLifecycle::NeedsReview;
                        let draft = ActivityDraft {
                            workstack_id: Some(updated_workstack.workstack_id.clone()),
                            message_id: Some(message.message_id.clone()),
                            detail: json!({
                                "action": marker,
                                "detail": detail,
                                "finished_requests": agent.results.finished_requests,
                                "failed_requests": agent.results.failed_requests,
                            }),
                            ..ActivityDraft::default()
                        };
                        let _ = self.append_activity(
                            ctx,
                            &agent.agent_id,
                            AgentActivityKind::ActionValidated,
                            "measurement_recorded",
                            draft,
                        );
                    }
                    Err(_) => {
                        pending_reasons.push("succession_commit_unavailable".into());
                        updated_workstack.lifecycle = WorkstackLifecycle::NeedsReview;
                    }
                }
            } else if matches!(
                action.kind,
                AgentActionKind::Call
                    | AgentActionKind::Run
                    | AgentActionKind::Think
                    | AgentActionKind::Improve
            ) {
                let workstack = self
                    .load_workstack(&scope, &updated_workstack.workstack_id)?
                    .map(|(ws, _)| ws)
                    .unwrap_or_else(|| updated_workstack.clone());
                inbox::TurnFence::verify(ctx, &workstack)?;
                ctx.runtime.authorize_nested(ctx.caller, AGENT_DOMAIN, "submit_request").await?;
                let effect = self
                    .execute_effect_action(
                        ctx,
                        &agent,
                        &workstack,
                        &message,
                        &action,
                        &ordered,
                    )
                    .await;
                match effect {
                    Ok(outcome) => {
                        let failed = outcome.receipt.as_ref().is_some_and(|receipt| !receipt.success)
                            || !domain_succeeded(&outcome.result);
                        self.record_effect_outcome(ctx, &agent.agent_id, &workstack, message, &action, outcome)?;
                        if failed {
                            effect_failed = true;
                            pending_reasons.push("operation_failed".into());
                            updated_workstack.lifecycle = WorkstackLifecycle::Failed;
                        }
                    }
                    Err(error) => {
                        let status = if error.is_denied() {
                            "denied"
                        } else {
                            "needs_review"
                        };
                        pending_reasons.push(format!(
                            "{}:{status}",
                            action_kind_name(action.kind)
                        ));
                        effect_failed |= !error.is_denied();
                        updated_workstack.lifecycle = if error.is_denied() || error.is_review() {
                            WorkstackLifecycle::NeedsReview
                        } else {
                            WorkstackLifecycle::OutcomeUnknown
                        };
                        let draft = ActivityDraft {
                            workstack_id: Some(updated_workstack.workstack_id.clone()),
                            message_id: Some(message.message_id.clone()),
                            task_id: Some(action.code.to_string()),
                            detail: json!({
                                "action": action_kind_name(action.kind),
                                "status": status,
                            }),
                            ..ActivityDraft::default()
                        };
                        let _ = self.append_activity(
                            ctx,
                            &agent.agent_id,
                            AgentActivityKind::ActionRejected,
                            status,
                            draft,
                        );
                    }
                }
            }
        }
        if pending_reasons != updated_workstack.pending_reasons || effect_failed {
            let mut current = self
                .load_workstack(&scope, &updated_workstack.workstack_id)?
                .map(|(ws, _)| ws)
                .unwrap_or_else(|| updated_workstack.clone());
            if current.is_terminal() || current.lifecycle == WorkstackLifecycle::Paused {
                inbox::TurnFence::settle(ctx, &current)?;
                return Ok(Some(current));
            }
            let previous_revision = current.revision;
            current.pending_reasons = pending_reasons;
            current.lifecycle = updated_workstack.lifecycle;
            current.updated_at_unix_ms = now_ms();
            current.revision = current
                .revision
                .checked_add(1)
                .ok_or_else(|| refused("workstack revision exhausted"))?;
            current.validate().map_err(RuntimeError::before_effect)?;
            let writer = self
                .core()
                .orchestration_writer(ctx.operation, AGENT_DOMAIN, &workstack_key(&current.workstack_id))
                .map_err(RuntimeError::before_effect)?;
            self.core()
                .orchestration_cas(
                    &writer,
                    Some(previous_revision),
                    serde_json::to_value(&current)
                        .map_err(|e| RuntimeError::before_effect(e.into()))?,
                )
                .map_err(RuntimeError::before_effect)?;
            updated_workstack = current;
        }
        inbox::TurnFence::settle(ctx, &updated_workstack)?;
        let turn = match updated_workstack.lifecycle {
            WorkstackLifecycle::Satisfied => Turn::Finished,
            WorkstackLifecycle::Failed => Turn::Failed,
            WorkstackLifecycle::NeedsReview if effect_failed => Turn::Failed,
            WorkstackLifecycle::NeedsReview => Turn::Review,
            _ => Turn::Open {
                past_deadline: updated_workstack.budget.deadline_unix_ms <= now_ms(),
            },
        };
        // The step is committed; a lost count must not report it as not run.
        if let Err(error) = self.record_root_outcome(ctx, &agent.agent_id, agent.revision, &step_digest, turn, &updated_workstack) {
            tracing::warn!(agent_id = %agent.agent_id, %error, "agent turn was not counted");
        }
        // Asking a person about a reply means the reply was not good enough.
        if message.kind == AgentMessageKind::Reply
            && turn == Turn::Review
            && let Some(replier) = self.load_agent(&scope, &message.sender)?
        {
            let digest = replier
                .pinned_step()
                .unwrap_or(runtime_step::BASE_STEP_DIGEST)
                .to_owned();
            if let Err(error) = self.record_turn(ctx, &message.sender, &digest, Turn::SentBack) {
                tracing::warn!(agent_id = %message.sender, %error, "sent back reply was not counted");
            }
        }
        Ok(Some(updated_workstack))
    }

    fn plan_step_outcome(
        &self,
        workstack: &WorkstackRecord,
        kind: AgentMessageKind,
        actions: &[step::StepAction],
        ordered: &step::OrderedFacts,
        status: u16,
    ) -> Result<(WorkstackRecord, Vec<step::StepAction>, Vec<String>), RuntimeError> {
        let mut next = workstack.clone();
        let mut pending = Vec::new();
        let mut deferred = Vec::new();
        if status == STATUS_NEEDS_REVIEW {
            next.lifecycle = WorkstackLifecycle::NeedsReview;
            pending.push("step_requested_review".into());
            return Ok((next, deferred, pending));
        }
        if actions.is_empty()
            && !matches!(kind, AgentMessageKind::Request | AgentMessageKind::Reply)
        {
            return Ok((next, deferred, pending));
        }
        if actions.is_empty() {
            next.lifecycle = WorkstackLifecycle::NeedsReview;
            pending.push("step_returned_no_action".into());
            return Ok((next, deferred, pending));
        }
        for action in actions {
            match action.kind {
                AgentActionKind::Study => {
                    deferred.push(action.clone());
                    next.lifecycle = WorkstackLifecycle::Working;
                }
                AgentActionKind::Ask => {
                    deferred.push(action.clone());
                    next.lifecycle = WorkstackLifecycle::Working;
                }
                AgentActionKind::Finish => {
                    let satisfied = !workstack.evidence.is_empty()
                        && workstack.evidence.iter().all(|evidence| evidence.satisfied)
                        && ordered.facts.entries.iter().any(|entry| entry.kind == step::FACT_EVIDENCE);
                    if satisfied {
                        next.lifecycle = WorkstackLifecycle::Satisfied;
                        next.result.get_or_insert_with(|| WorkstackResult {
                            outcome: "satisfied".into(),
                            summary: "evidence satisfied".into(),
                            receipt_refs: Vec::new(),
                            reasoning_unverified: false,
                        });
                    } else {
                        next.lifecycle = WorkstackLifecycle::NeedsReview;
                        pending.push("missing_evidence".into());
                    }
                }
                AgentActionKind::Review => {
                    next.lifecycle = WorkstackLifecycle::NeedsReview;
                    pending.push(format!("review_code_{}", action.code));
                }
                AgentActionKind::Reply => {
                    deferred.push(action.clone());
                    next.lifecycle = WorkstackLifecycle::Working;
                }
                AgentActionKind::Wait => {
                    next.lifecycle = WorkstackLifecycle::Working;
                    pending.push("waiting_for_named_result".into());
                }
                AgentActionKind::Call
                | AgentActionKind::Run
                | AgentActionKind::Think
                | AgentActionKind::Improve
                | AgentActionKind::Find
                | AgentActionKind::Split
                | AgentActionKind::Merge => {
                    deferred.push(action.clone());
                    next.lifecycle = WorkstackLifecycle::Working;
                }
            }
        }
        Ok((next, deferred, pending))
    }

    /// The model this agent may think with now, if there is one.
    async fn thinker(&self, ctx: &BackendContext<'_>, agent: &AgentRecord) -> Option<Thinker> {
        match agent.role.as_str() {
            "chatbot" => Some(Thinker::Chat { control_plane: false }),
            "control_plane" => self
                .runtime
                .current_grants(ctx.caller)
                .await
                .ok()?
                .contains(crate::chat_mode_policy::CONTROL_PLANE_GRANT)
                .then_some(Thinker::Chat { control_plane: true }),
            role => {
                let role = Self::executor_role_for_agent(role)?;
                let binding = crate::runtime_execution_delegation::resolve_role_binding(
                    self.runtime,
                    ctx.caller,
                    role,
                )
                .await
                .ok()?;
                Some(Thinker::Bound(role, Box::new(binding.role.inference?)))
            }
        }
    }

    /// Put the request before the agent's model, with what the agent knows.
    async fn think(
        &self,
        ctx: &BackendContext<'_>,
        agent: &AgentRecord,
        workstack: &WorkstackRecord,
    ) -> Result<EffectOutcome, RuntimeError> {
        let thinker = self
            .thinker(ctx, agent)
            .await
            .ok_or_else(|| RuntimeError::review("no model is bound for this agent"))?;
        let (system, request) = self.think_input(ctx, agent, workstack).await?;
        let (plugin_id, method, receipt, text) = match thinker {
            Thinker::Chat { control_plane } => {
                let text = ctx.await_mounted_callback(
                    crate::runtime_chat::answer_as_chatbot(ctx, control_plane, &system, &request),
                ).await??;
                (THINK.0.to_owned(), THINK.1.to_owned(), None, text)
            }
            Thinker::Bound(role, inference) => {
                let operation = &inference.operation;
                let (result, receipt) = self
                    .call_via_fuse_as(
                        ctx,
                        &agent.agent_id,
                        &agent.role,
                        role,
                        workstack,
                        &operation.plugin_id,
                        &operation.method,
                        thinking_arguments(&inference, &format!("{system}\n\n{request}")),
                    )
                    .await?;
                let text = result["text"]
                    .as_str()
                    .or_else(|| result["content"].as_str())
                    .unwrap_or_default()
                    .to_owned();
                (operation.plugin_id.clone(), operation.method.clone(), Some(receipt), text)
            }
        };
        let text = text.trim();
        if text.is_empty() {
            return Err(RuntimeError::review("the agent's model gave no answer"));
        }
        let answer = clip(text, MAX_ANSWER_BYTES).to_owned();
        Ok(EffectOutcome {
            plugin_id,
            method,
            receipt,
            result: json!({"answer": answer}),
            answer: Some(answer),
        })
    }

    async fn execute_effect_action(
        &self,
        ctx: &BackendContext<'_>,
        agent: &AgentRecord,
        workstack: &WorkstackRecord,
        message: &MessageRecord,
        action: &step::StepAction,
        ordered: &step::OrderedFacts,
    ) -> Result<EffectOutcome, RuntimeError> {
        match action.kind {
            AgentActionKind::Call => {
                let binding = ordered
                    .binding(action.target)
                    .ok_or_else(|| RuntimeError::denied("call action has no offered operation handle"))?;
                let step::FactBinding::Operation {
                    plugin_id,
                    method,
                    ..
                } = binding
                else {
                    return Err(RuntimeError::denied("call action target is not an offered operation"));
                };
                let allowed = ordered
                    .entry(action.target)
                    .is_some_and(|entry| entry.flags & step::FACT_FLAG_ALLOWED != 0);
                if !allowed {
                    return Err(RuntimeError::denied("call action operation is not permitted"));
                }
                if (plugin_id.as_str(), method.as_str()) == THINK {
                    return self.think(ctx, agent, workstack).await;
                }
                self.execute_requested_operation(ctx, agent, workstack, message, plugin_id, method).await
            }
            AgentActionKind::Run => {
                let binding = ordered
                    .binding(action.target)
                    .ok_or_else(|| RuntimeError::denied("run action has no offered workflow handle"))?;
                match binding {
                    step::FactBinding::Workflow { workflow_id } => {
                        if step::is_forbidden_authority_method("workflows", "run_workflow") {
                            return Err(RuntimeError::denied("run_workflow is not offered"));
                        }
                        let store = self.runtime.chat().episode_store().clone();
                        let scope = Self::orchestration_scope(ctx.caller);
                        let remaining = store
                            .get_orchestration_budget(&scope, &workstack.root_id)
                            .ok()
                            .flatten()
                            .map(|view| view.remaining)
                            .unwrap_or(0);
                        if remaining == 0 {
                            return Err(RuntimeError::review(
                                "shared root budget has no remaining workflow capacity",
                            ));
                        }
                        let arguments = json!({
                            "workflow_id": workflow_id,
                            "workflow_version": message.payload["workflow_version"],
                            "workstack_id": workstack.workstack_id,
                            "root_id": workstack.root_id,
                            "budget_max_tasks": remaining.min(64),
                            "deadline_seconds": (workstack.budget.deadline_unix_ms - now_ms()) / 1000,
                        });
                        let completed = ctx.mounted_workflow("run_workflow", arguments, &agent.agent_id).await?;
                        Ok(EffectOutcome {
                            plugin_id: "workflows".into(),
                            method: "run_workflow".into(),
                            receipt: Some(completed.receipt),
                            result: completed.result,
                            answer: None,
                        })
                    }
                    _ => Err(RuntimeError::denied(
                        "run action target is not an offered workflow or ready node",
                    )),
                }
            }
            AgentActionKind::Think => self.think(ctx, agent, workstack).await,
            AgentActionKind::Improve => self.improve_step(ctx, agent, workstack).await,
            _ => Err(RuntimeError::denied("action is not an effect action")),
        }
    }

    fn record_effect_outcome(
        &self,
        ctx: &BackendContext<'_>,
        agent_id: &str,
        workstack: &WorkstackRecord,
        message: &MessageRecord,
        action: &step::StepAction,
        outcome: EffectOutcome,
    ) -> Result<(), RuntimeError> {
        let scope = private_scope(ctx);
        let mut updated = self
            .load_workstack(&scope, &workstack.workstack_id)?
            .map(|(ws, _)| ws)
            .ok_or_else(|| RuntimeError::before_effect(anyhow::anyhow!("workstack disappeared")))?;
        inbox::TurnFence::verify(ctx, &updated)?;
        let receipt = outcome.receipt.as_ref();
        let operation_id = receipt.map_or_else(
            || ctx.operation_id.to_string(),
            |receipt| receipt.operation_id.clone(),
        );
        let success = receipt.is_none_or(|receipt| receipt.success) && domain_succeeded(&outcome.result);
        let starts_workflow = outcome.plugin_id == "workflows" && outcome.method == "run_workflow";
        let evidence = EvidenceRef {
            kind: format!("{}.{}", outcome.plugin_id, outcome.method),
            reference: operation_id.clone(),
            satisfied: success && !starts_workflow,
            digest: receipt
                .map_or_else(
                    || BridgeCore::method_value_digest(&outcome.result),
                    |receipt| BridgeCore::method_value_digest(&receipt.result),
                )
                .ok(),
        };
        if let Some(answer) = outcome.answer.filter(|_| success) {
            updated.result = Some(WorkstackResult {
                outcome: "answered".into(),
                summary: answer,
                receipt_refs: receipt
                    .map(|receipt| receipt.operation_id.clone())
                    .into_iter()
                    .collect(),
                reasoning_unverified: true,
            });
        }
        if !updated.evidence.iter().any(|item| item.reference == evidence.reference) {
            // A failed assertion in a workflow is distinguishable from a
            // transport failure only after specialist::checked_output matched
            // the complete typed result to this exact execution receipt.
            let nonzero = updated.workflow_refs.iter().any(|r| r.starts_with("parent_run:"))
                && outcome.plugin_id == "identity_sled" && outcome.method == "execute_in_owned_container"
                && receipt.is_some_and(|r| r.success)
                && outcome.result["exit_code"].as_i64().is_some_and(|code| code != 0);
            let domain = nonzero.then(|| EvidenceRef {
                kind: "owned_container_exit_nonzero".into(),
                reference: evidence.reference.clone(),
                satisfied: false,
                digest: evidence.digest.clone(),
            });
            updated.evidence.push(evidence);
            updated.evidence.extend(domain);
        }
        if success && !starts_workflow && updated.coordination.is_some() {
            if receipt.is_none() {
                return Err(RuntimeError::review("coordinated answer requires its own attributed receipt"));
            }
            coordination::record_reply(&mut updated, agent_id, &operation_id)?;
        }
        if starts_workflow && success {
            let run_id = outcome.result["run_id"].as_str().filter(|id| !id.is_empty())
                .ok_or_else(|| RuntimeError::unknown(anyhow::anyhow!("workflow receipt lacks run reference")))?;
            let reference = format!("run:{run_id}");
            if !updated.workflow_refs.contains(&reference) {
                updated.workflow_refs.push(reference);
            }
        }
        updated.revision = updated
            .revision
            .checked_add(1)
            .ok_or_else(|| refused("workstack revision exhausted"))?;
        updated.updated_at_unix_ms = now_ms();
        updated.validate().map_err(RuntimeError::before_effect)?;
        let writer = self
            .core()
            .orchestration_writer(
                ctx.operation,
                AGENT_DOMAIN,
                &workstack_key(&updated.workstack_id),
            )
            .map_err(RuntimeError::before_effect)?;
        self.core()
            .orchestration_cas(
                &writer,
                Some(workstack.revision),
                serde_json::to_value(&updated).map_err(|e| RuntimeError::before_effect(e.into()))?,
            )
            .map_err(RuntimeError::before_effect)?;
        let draft = ActivityDraft {
            workstack_id: Some(updated.workstack_id.clone()),
            message_id: Some(message.message_id.clone()),
            operation_id: Some(operation_id),
            detail: json!({
                "action": action_kind_name(action.kind),
                "plugin": outcome.plugin_id,
                "method": outcome.method,
                "success": success,
                "event_id": receipt.map(|receipt| receipt.event_id),
                "terminal_event_id": receipt.map(|receipt| receipt.terminal_event_id),
                "workflow_refs": updated.workflow_refs.len(),
            }),
            ..ActivityDraft::default()
        };
        let _ = self.append_activity(
            ctx,
            agent_id,
            AgentActivityKind::CallReceiptLinked,
            if success { "succeeded" } else { "domain_failed" },
            draft,
        );
        Ok(())
    }

    fn enqueue_busy_upstream_message(
        &self,
        ctx: &BackendContext<'_>,
        current: &AgentRecord,
        parent: &MessageRecord,
        target_agent_id: &str,
    ) -> Result<(), RuntimeError> {
        let scope = private_scope(ctx);
        let Some(envelope) = self.load_agent_record_envelope(&scope, &current.agent_id)? else {
            return Ok(());
        };
        let mut agent: AgentRecord = serde_json::from_value(envelope.value.clone())
            .map_err(|e| RuntimeError::before_effect(e.into()))?;
        let sequence = agent.next_message_sequence;
        agent.next_message_sequence = sequence
            .checked_add(1)
            .ok_or_else(|| refused("message sequence exhausted"))?;
        agent.revision = agent
            .revision
            .checked_add(1)
            .ok_or_else(|| refused("agent revision exhausted"))?;
        agent.updated_at_unix_ms = now_ms();
        let message = MessageRecord {
            message_id: format!("message:{}:{}", agent.agent_id, sequence),
            agent_id: agent.agent_id.clone(),
            sequence,
            sender: "host".into(),
            kind: AgentMessageKind::BusyUpstream,
            workstack_id: parent.workstack_id.clone(),
            root_id: parent.root_id.clone(),
            budget_share: parent.budget_share.clone(),
            scope: parent.scope.clone(),
            evidence_wanted: Vec::new(),
            text_ref: None,
            payload: json!({"busy_upstream_agent_id": target_agent_id}),
            reply_to: Some(parent.message_id.clone()),
            receipts: Vec::new(),
            missing_evidence: Vec::new(),
            depth: parent.depth,
            read: false,
            created_at_unix_ms: now_ms(),
            revision: 1,
        };
        message.validate().map_err(RuntimeError::before_effect)?;
        let writer = self
            .core()
            .orchestration_writer(
                ctx.operation,
                AGENT_DOMAIN,
                &message_key(&message.agent_id, sequence),
            )
            .map_err(RuntimeError::before_effect)?;
        let updates = vec![
            OrchestrationRecordUpdate {
                key: message_key(&message.agent_id, sequence),
                expected_revision: None,
                value: serde_json::to_value(&message)
                    .map_err(|e| RuntimeError::before_effect(e.into()))?,
            },
            OrchestrationRecordUpdate {
                key: agent_key(&agent.agent_id),
                expected_revision: Some(envelope.revision),
                value: serde_json::to_value(&agent)
                    .map_err(|e| RuntimeError::before_effect(e.into()))?,
            },
        ];
        self.core()
            .orchestration_cas_records(&writer, updates)
            .map(|_| ())
            .map_err(RuntimeError::before_effect)
    }

    fn enqueue_child_message(
        &self,
        ctx: &BackendContext<'_>,
        target: &AgentRecord,
        workstack: &WorkstackRecord,
        parent: &MessageRecord,
        action: &step::StepAction,
    ) -> Result<(), RuntimeError> {
        let scope = private_scope(ctx);
        self.ensure_builtins_if_agent(ctx.operation, &target.agent_id)?;
        let Some(target_record) = self.load_agent_record_envelope(&scope, &target.agent_id)? else {
            return Err(refused("ask recipient unavailable"));
        };
        let mut target_agent: AgentRecord = serde_json::from_value(target_record.value.clone())
            .map_err(|e| RuntimeError::before_effect(e.into()))?;
        if !target_agent.accepts_new_messages() || target_agent.definition_version != target.definition_version
            || target_agent.open_request_count >= step::MAX_AGENT_REQUESTS
        { return Err(RuntimeError::review("ask target unavailable or at capacity")) }
        let sequence = target_agent.next_message_sequence;
        target_agent.next_message_sequence = sequence
            .checked_add(1)
            .ok_or_else(|| refused("message sequence exhausted"))?;
        target_agent.open_request_count = target_agent.open_request_count.saturating_add(1);
        target_agent.revision = target_agent
            .revision
            .checked_add(1)
            .ok_or_else(|| refused("agent revision exhausted"))?;
        target_agent.updated_at_unix_ms = now_ms();
        let mut child_budget = parent.budget_share.clone().unwrap_or_else(|| workstack.budget.clone());
        if action.budget_share > 0 {
            child_budget.max_cost_microunits = child_budget.max_cost_microunits.min(action.budget_share);
        }
        let child = MessageRecord {
            message_id: format!("message:{}:{}", target.agent_id, sequence),
            agent_id: target.agent_id.clone(),
            sequence,
            sender: parent.agent_id.clone(),
            kind: AgentMessageKind::Request,
            workstack_id: Some(workstack.workstack_id.clone()),
            root_id: Some(workstack.root_id.clone()),
            budget_share: Some(child_budget),
            scope: parent.scope.clone(),
            evidence_wanted: parent.evidence_wanted.clone(),
            text_ref: None,
            payload: json!({"definition_version": target_agent.definition_version, "budget_share": action.budget_share}),
            reply_to: Some(parent.message_id.clone()),
            receipts: Vec::new(),
            missing_evidence: Vec::new(),
            depth: parent.depth.saturating_add(1),
            read: false,
            created_at_unix_ms: now_ms(),
            revision: 1,
        };
        child
            .validate()
            .map_err(RuntimeError::before_effect)?;
        let mut updated_workstack = workstack.clone();
        updated_workstack.agents_asked.push(target.agent_id.clone());
        updated_workstack.expansion_count = updated_workstack
            .expansion_count
            .saturating_add(1);
        updated_workstack.ask_refs.push(child.message_id.clone());
        updated_workstack.updated_at_unix_ms = now_ms();
        updated_workstack.revision = updated_workstack
            .revision
            .checked_add(1)
            .ok_or_else(|| refused("workstack revision exhausted"))?;
        updated_workstack
            .validate()
            .map_err(RuntimeError::before_effect)?;
        let reservation_id = format!("ask:{}", child.message_id);
        let reservation = self.reserve_root_budget_guard(
            ctx.caller,
            &workstack.root_id,
            "agents",
            &reservation_id,
            1,
            1,
            0,
        )?;
        let writer = self
            .core()
            .orchestration_writer(ctx.operation, AGENT_DOMAIN, &message_key(&child.agent_id, sequence))
            .map_err(RuntimeError::before_effect)?;
        let mut updates = vec![
            OrchestrationRecordUpdate {
                key: message_key(&child.agent_id, sequence),
                expected_revision: None,
                value: serde_json::to_value(&child)
                    .map_err(|e| RuntimeError::before_effect(e.into()))?,
            },
            OrchestrationRecordUpdate {
                key: agent_key(&target_agent.agent_id),
                expected_revision: Some(target_record.revision),
                value: serde_json::to_value(&target_agent)
                    .map_err(|e| RuntimeError::before_effect(e.into()))?,
            },
            OrchestrationRecordUpdate {
                key: workstack_key(&updated_workstack.workstack_id),
                expected_revision: Some(workstack.revision),
                value: serde_json::to_value(&updated_workstack)
                    .map_err(|e| RuntimeError::before_effect(e.into()))?,
            },
        ];
        if let Some(trial) = self.trial_update(ctx, &target.agent_id)? { updates.push(trial); }
        match self.core().orchestration_cas_records(&writer, updates) {
            Ok(_) => reservation.commit(),
            Err(error) => {
                drop(reservation);
                Err(RuntimeError::before_effect(error))
            }
        }
    }

    fn load_definition_head(
        &self,
        scope: &StateScope,
        kind: &str,
        id: &str,
    ) -> Result<Option<(OrchestrationRecord, u64)>, RuntimeError> {
        let head = self
            .core()
            .orchestration_get(scope, AGENT_DOMAIN, &format!("{kind}:{id}"))
            .map_err(RuntimeError::before_effect)?;
        head.map(|record| {
            let version = record
                .value
                .get("version")
                .and_then(Value::as_u64)
                .ok_or_else(|| refused("definition head has no version"))?;
            Ok((record, version))
        })
        .transpose()
    }

    fn load_definition_body(
        &self,
        scope: &StateScope,
        kind: &str,
        id: &str,
        version: u64,
    ) -> Result<Option<Value>, RuntimeError> {
        Ok(self
            .core()
            .orchestration_get(
                scope,
                AGENT_DOMAIN,
                &format!("{kind}_version:{id}:{version:020}"),
            )
            .map_err(RuntimeError::before_effect)?
            .map(|record| record.value))
    }

    fn list_definitions(
        &self,
        scope: &StateScope,
        kind: &str,
        input: &PageInput,
    ) -> Result<RecordPage, RuntimeError> {
        let prefix = format!("{kind}:");
        let rows = self.page(scope, &prefix, input)?;
        let mut records = Vec::new();
        let mut last = None;
        for (key, record) in &rows {
            let id = key.strip_prefix(&prefix).unwrap_or(key);
            let version = record.value.get("version").and_then(Value::as_u64).unwrap_or(0);
            let body = if version > 0 {
                self.load_definition_body(scope, kind, id, version)?
            } else {
                None
            };
            let out = RecordOutput::available(
                json!({"head": record.value, "body": body}),
                record.revision,
            );
            records.push(out);
            last = Some(key.clone());
        }
        let truncated = rows.len() == usize::from(input.limit);
        Ok(RecordPage {
            records,
            next_after: if truncated { last } else { None },
            truncated,
            outcome: Some(MethodOutcome::Available),
            reason: None,
        })
    }

    fn get_definition(
        &self,
        scope: &StateScope,
        kind: &str,
        id: &str,
    ) -> Result<RecordOutput, RuntimeError> {
        let Some((head, version)) = self.load_definition_head(scope, kind, id)? else {
            return Ok(RecordOutput::not_found("definition not found"));
        };
        let body = self.load_definition_body(scope, kind, id, version)?;
        Ok(RecordOutput::available(
            json!({"head": head.value, "body": body}),
            head.revision,
        ))
    }

    fn role_view_from_values(head: &Value, body: &Value) -> Result<ExecutionRoleView, RuntimeError> {
        let role: ExecutorDelegationRole = serde_json::from_value(body.clone())
            .map_err(|e| RuntimeError::before_effect(e.into()))?;
        Ok(ExecutionRoleView {
            role_id: role.role_id,
            version: role.version,
            enabled: role.enabled,
            executor_principal_id: role.executor_principal_id,
            container_id: role.container_id,
            requestor_principal_id: role.requestor_principal_id,
            project_id: role.project_id,
            resource_prefixes: role.resource_prefixes,
            read_only: role.read_only,
            operations: role.operations,
            inference: role.inference,
            judgment: role.judgment,
            expires_unix_ms: role.expires_unix_ms,
            budget: role.budget,
            disclose_result: role.disclose_result,
            approved_by: role.approved_by,
            disabled: head.get("disabled").and_then(Value::as_bool).unwrap_or(false),
            retired: head
                .get("retired")
                .cloned()
                .and_then(|v| serde_json::from_value(v).ok())
                .unwrap_or_default(),
        })
    }

    fn policy_view_from_values(head: &Value, body: &Value) -> Result<UtilityPolicyView, RuntimeError> {
        let policy: UtilityPolicy = serde_json::from_value(body.clone())
            .map_err(|e| RuntimeError::before_effect(e.into()))?;
        Ok(UtilityPolicyView {
            policy_id: policy.policy_id,
            version: policy.version,
            project_id: policy.project_id,
            enabled: policy.enabled,
            approved_by: policy.approved_by,
            features: policy.features,
            minimum_score: policy.minimum_score,
            minimum_margin: policy.minimum_margin,
            ties_require_review: policy.ties_require_review,
            tie_break: policy.tie_break,
            judgment_policy_version: policy.judgment_policy_version,
            disabled: head.get("disabled").and_then(Value::as_bool).unwrap_or(false),
            retired: head
                .get("retired")
                .cloned()
                .and_then(|v| serde_json::from_value(v).ok())
                .unwrap_or_default(),
        })
    }

    fn load_role_view(
        &self,
        scope: &StateScope,
        id: &str,
    ) -> Result<Option<(ExecutionRoleView, u64)>, RuntimeError> {
        let Some((head, version)) = self.load_definition_head(scope, "role", id)? else {
            return Ok(None);
        };
        let body = self
            .load_definition_body(scope, "role", id, version)?
            .ok_or_else(|| refused("execution role body is unavailable"))?;
        Ok(Some((Self::role_view_from_values(&head.value, &body)?, head.revision)))
    }

    fn load_policy_view(
        &self,
        scope: &StateScope,
        id: &str,
    ) -> Result<Option<(UtilityPolicyView, u64)>, RuntimeError> {
        let Some((head, version)) = self.load_definition_head(scope, "policy", id)? else {
            return Ok(None);
        };
        let body = self
            .load_definition_body(scope, "policy", id, version)?
            .ok_or_else(|| refused("utility policy body is unavailable"))?;
        Ok(Some((Self::policy_view_from_values(&head.value, &body)?, head.revision)))
    }

    fn list_role_views(
        &self,
        scope: &StateScope,
        input: &PageInput,
    ) -> Result<ExecutionRolePage, RuntimeError> {
        let rows = self.page(scope, "role:", input)?;
        let mut roles = Vec::new();
        for (key, _) in &rows {
            let id = key.strip_prefix("role:").unwrap_or(key);
            if let Some((view, _)) = self.load_role_view(scope, id)? {
                roles.push(view);
            }
        }
        let truncated = rows.len() == usize::from(input.limit);
        Ok(ExecutionRolePage {
            roles,
            next_after: if truncated {
                rows.last().map(|(key, _)| key.clone())
            } else {
                None
            },
            truncated,
            outcome: MethodOutcome::Available,
            reason: None,
        })
    }

    fn list_policy_views(
        &self,
        scope: &StateScope,
        input: &PageInput,
    ) -> Result<UtilityPolicyPage, RuntimeError> {
        let rows = self.page(scope, "policy:", input)?;
        let mut policies = Vec::new();
        for (key, _) in &rows {
            let id = key.strip_prefix("policy:").unwrap_or(key);
            if let Some((view, _)) = self.load_policy_view(scope, id)? {
                policies.push(view);
            }
        }
        let truncated = rows.len() == usize::from(input.limit);
        Ok(UtilityPolicyPage {
            policies,
            next_after: if truncated {
                rows.last().map(|(key, _)| key.clone())
            } else {
                None
            },
            truncated,
            outcome: MethodOutcome::Available,
            reason: None,
        })
    }

    async fn put_role(
        &self,
        ctx: &BackendContext<'_>,
        input: PutRoleInput,
    ) -> Result<BackendOutcome, RuntimeError> {
        input.validate().map_err(RuntimeError::before_effect)?;
        self.require_owner_person(ctx.caller).await?;
        let now = now_ms();
        input.role.budget.validate(now).map_err(RuntimeError::before_effect)?;
        if input.role.expires_unix_ms <= now
            || input.role.expires_unix_ms < input.role.budget.deadline_unix_ms
        {
            return Ok(outcome(
                ctx,
                serde_json::to_value(ExecutionRoleOutput {
                    outcome: MethodOutcome::Refused,
                    role: None,
                    revision: None,
                    reason: Some("role expiry does not cover its budget deadline".into()),
                })
                .map_err(|e| RuntimeError::before_effect(e.into()))?,
            ));
        }
        for op in &input.role.operations {
            op.validate().map_err(RuntimeError::before_effect)?;
        }
        if let Some(inference) = &input.role.inference {
            inference.validate().map_err(RuntimeError::before_effect)?;
        }
        if let Some(judgment) = &input.role.judgment {
            judgment.validate().map_err(RuntimeError::before_effect)?;
        }
        if input.role.inference.is_some() != input.role.judgment.is_some() {
            return Ok(outcome(
                ctx,
                serde_json::to_value(ExecutionRoleOutput {
                    outcome: MethodOutcome::Refused,
                    role: None,
                    revision: None,
                    reason: Some("inference and judgment groups must be supplied together".into()),
                })
                .map_err(|e| RuntimeError::before_effect(e.into()))?,
            ));
        }
        for prefix in &input.role.resource_prefixes {
            recipes::validate_resource_selector(prefix).map_err(RuntimeError::before_effect)?;
        }
        let scope = private_scope(ctx);
        let project = input.role.project_id.clone();
        let role_id = input.role.role_id.clone();
        let previous = self.load_definition_head(&scope, "role", &role_id)?;
        let previous_revision = previous.as_ref().map(|(record, _)| record.revision);
        let previous_version = previous.as_ref().map(|(_, version)| *version).unwrap_or(0);
        if let Some(expected) = input.expected_revision {
            if expected != previous_version && expected != previous_revision.unwrap_or(0) {
                return Ok(outcome(
                    ctx,
                    serde_json::to_value(ExecutionRoleOutput {
                        outcome: MethodOutcome::Refused,
                        role: None,
                        revision: None,
                        reason: Some("execution role revision conflict".into()),
                    })
                    .map_err(|e| RuntimeError::before_effect(e.into()))?,
                ));
            }
        }
        let next_version = previous_version
            .checked_add(1)
            .ok_or_else(|| refused("execution role version exhausted"))?;
        let mut role = input.role;
        role.version = next_version;
        role.enabled = true;
        role.approved_by = ctx.caller.principal_id.clone();
        if let Err(error) = role.validate(now) {
            return Ok(outcome(
                ctx,
                serde_json::to_value(ExecutionRoleOutput {
                    outcome: MethodOutcome::Refused,
                    role: None,
                    revision: None,
                    reason: Some(error.to_string()),
                })
                .map_err(|e| RuntimeError::before_effect(e.into()))?,
            ));
        }
        let writer = self
            .core()
            .owner_definition_writer(
                ctx.operation,
                &project,
                "role",
                &role_id,
                Some(next_version),
                previous_revision,
            )
            .map_err(RuntimeError::before_effect)?;
        let head = json!({"version": next_version, "disabled": false, "retired": []});
        let version_value = serde_json::to_value(&role)
            .map_err(|e| RuntimeError::before_effect(e.into()))?;
        let version_key = format!("role_version:{role_id}:{next_version:020}");
        self.core()
            .orchestration_publish_definition(
                &writer,
                previous_revision,
                head.clone(),
                &version_key,
                version_value,
            )
            .map_err(RuntimeError::before_effect)?;
        let role_value = serde_json::to_value(&role)
            .map_err(|e| RuntimeError::before_effect(e.into()))?;
        let view = Self::role_view_from_values(&head, &role_value)?;
        Ok(outcome(
            ctx,
            serde_json::to_value(ExecutionRoleOutput {
                outcome: MethodOutcome::Available,
                role: Some(view),
                revision: Some(previous_revision.unwrap_or(0) + 1),
                reason: None,
            })
            .map_err(|e| RuntimeError::before_effect(e.into()))?,
        ))
    }

    async fn disable_definition(
        &self,
        ctx: &BackendContext<'_>,
        kind: &str,
        input: RevisionInput,
    ) -> Result<BackendOutcome, RuntimeError> {
        input.validate().map_err(RuntimeError::before_effect)?;
        self.require_owner_person(ctx.caller).await?;
        let scope = private_scope(ctx);
        let Some((head, version)) = self.load_definition_head(&scope, kind, &input.id)? else {
            let output = if kind == "role" {
                serde_json::to_value(ExecutionRoleOutput {
                    outcome: MethodOutcome::NotFound,
                    role: None,
                    revision: None,
                    reason: Some("definition not found".into()),
                })
            } else {
                serde_json::to_value(UtilityPolicyOutput {
                    outcome: MethodOutcome::NotFound,
                    policy: None,
                    revision: None,
                    reason: Some("definition not found".into()),
                })
            }
            .map_err(|e| RuntimeError::before_effect(e.into()))?;
            return Ok(outcome(ctx, output));
        };
        if head.revision != input.expected_revision {
            let output = if kind == "role" {
                serde_json::to_value(ExecutionRoleOutput {
                    outcome: MethodOutcome::Refused,
                    role: None,
                    revision: Some(head.revision),
                    reason: Some("definition expected revision mismatch".into()),
                })
            } else {
                serde_json::to_value(UtilityPolicyOutput {
                    outcome: MethodOutcome::Refused,
                    policy: None,
                    revision: Some(head.revision),
                    reason: Some("definition expected revision mismatch".into()),
                })
            }
            .map_err(|e| RuntimeError::before_effect(e.into()))?;
            return Ok(outcome(ctx, output));
        }
        let body = self
            .load_definition_body(&scope, kind, &input.id, version)?
            .ok_or_else(|| refused("definition body is unavailable"))?;
        let project = body
            .get("project_id")
            .and_then(Value::as_str)
            .ok_or_else(|| refused("definition has no project"))?
            .to_owned();
        let writer = self
            .core()
            .owner_definition_writer(
                ctx.operation,
                &project,
                kind,
                &input.id,
                None,
                Some(head.revision),
            )
            .map_err(RuntimeError::before_effect)?;
        let disabled_head = json!({"version": version, "disabled": true, "retired": []});
        self.core()
            .orchestration_cas(&writer, Some(head.revision), disabled_head.clone())
            .map_err(RuntimeError::before_effect)?;
        let output = if kind == "role" {
            let view = Self::role_view_from_values(&disabled_head, &body)?;
            serde_json::to_value(ExecutionRoleOutput {
                outcome: MethodOutcome::Available,
                role: Some(view),
                revision: Some(head.revision + 1),
                reason: None,
            })
        } else {
            let view = Self::policy_view_from_values(&disabled_head, &body)?;
            serde_json::to_value(UtilityPolicyOutput {
                outcome: MethodOutcome::Available,
                policy: Some(view),
                revision: Some(head.revision + 1),
                reason: None,
            })
        }
        .map_err(|e| RuntimeError::before_effect(e.into()))?;
        Ok(outcome(ctx, output))
    }

    async fn put_policy(
        &self,
        ctx: &BackendContext<'_>,
        input: PutUtilityPolicyInput,
    ) -> Result<BackendOutcome, RuntimeError> {
        self.require_owner_person(ctx.caller).await?;
        let scope = private_scope(ctx);
        let project = input.policy.project_id.clone();
        if input.policy.policy_id.is_empty()
            || input.policy.project_id.is_empty()
            || input.policy.features.is_empty()
        {
            return Ok(outcome(
                ctx,
                serde_json::to_value(UtilityPolicyOutput {
                    outcome: MethodOutcome::Refused,
                    policy: None,
                    revision: None,
                    reason: Some("utility policy lacks an identifier, project or features".into()),
                })
                .map_err(|e| RuntimeError::before_effect(e.into()))?,
            ));
        }
        let policy_id = input.policy.policy_id.clone();
        let previous = self.load_definition_head(&scope, "policy", &policy_id)?;
        let previous_revision = previous.as_ref().map(|(record, _)| record.revision);
        let previous_version = previous.as_ref().map(|(_, version)| *version).unwrap_or(0);
        if let Some(expected) = input.expected_revision {
            if expected != previous_version && expected != previous_revision.unwrap_or(0) {
                return Ok(outcome(
                    ctx,
                    serde_json::to_value(UtilityPolicyOutput {
                        outcome: MethodOutcome::Refused,
                        policy: None,
                        revision: None,
                        reason: Some("utility policy revision conflict".into()),
                    })
                    .map_err(|e| RuntimeError::before_effect(e.into()))?,
                ));
            }
        }
        let next_version = previous_version
            .checked_add(1)
            .ok_or_else(|| refused("utility policy version exhausted"))?;
        let mut policy = input.policy;
        policy.version = next_version;
        policy.approved_by = ctx.caller.principal_id.clone();
        policy.enabled = true;
        policy.validate().map_err(RuntimeError::before_effect)?;
        let writer = self
            .core()
            .owner_definition_writer(
                ctx.operation,
                &project,
                "policy",
                &policy_id,
                Some(next_version),
                previous_revision,
            )
            .map_err(RuntimeError::before_effect)?;
        let head = json!({"version": next_version, "disabled": false, "retired": []});
        let version_value = serde_json::to_value(&policy)
            .map_err(|e| RuntimeError::before_effect(e.into()))?;
        let version_key = format!("policy_version:{policy_id}:{next_version:020}");
        self.core()
            .orchestration_publish_definition(
                &writer,
                previous_revision,
                head.clone(),
                &version_key,
                version_value,
            )
            .map_err(RuntimeError::before_effect)?;
        let policy_value = serde_json::to_value(&policy)
            .map_err(|e| RuntimeError::before_effect(e.into()))?;
        let view = Self::policy_view_from_values(&head, &policy_value)?;
        self.reevaluate_undispatched_workstacks(ctx, &scope, &policy.project_id).await?;
        Ok(outcome(
            ctx,
            serde_json::to_value(UtilityPolicyOutput {
                outcome: MethodOutcome::Available,
                policy: Some(view),
                revision: Some(previous_revision.unwrap_or(0) + 1),
                reason: None,
            })
            .map_err(|e| RuntimeError::before_effect(e.into()))?,
        ))
    }

    async fn check_step(
        &self,
        ctx: &BackendContext<'_>,
        input: StepVersionInput,
        submit: bool,
    ) -> Result<BackendOutcome, RuntimeError> {
        match input.agent_id.as_str() {
            lead::CHOICE_ID => self.check_lead_step(ctx, input, submit).await,
            chatbot::PLAN_ID => self.check_chat_step(ctx, input, submit).await,
            _ => self.gate_step(ctx, input, submit, None).await,
        }
    }
}

fn decode_hex_exact(value: &str, expected: usize) -> Result<Vec<u8>, RuntimeError> {
    if value.len() != expected * 2 {
        return Err(refused("record hex buffer has the wrong length"));
    }
    let raw = value.as_bytes();
    let mut out = Vec::with_capacity(expected);
    for pair in raw.chunks_exact(2) {
        let hi = (pair[0] as char)
            .to_digit(16)
            .ok_or_else(|| refused("record hex buffer is malformed"))?;
        let lo = (pair[1] as char)
            .to_digit(16)
            .ok_or_else(|| refused("record hex buffer is malformed"))?;
        out.push(((hi << 4) | lo) as u8);
    }
    Ok(out)
}


pub(crate) async fn dispatch(
    ctx: &BackendContext<'_>,
    method: &str,
    args: &Value,
) -> Result<BackendOutcome, RuntimeError> {
    let controller = AgentController::new(ctx.runtime);
    let scope = private_scope(ctx);
    match method {
        "list_agents" => {
            let input: PageInput = parse(args)?;
            if input.kind.as_deref() == Some("threetched") {
                return inventory::list(ctx, input).await;
            }
            let rows = controller.page(&scope, "agent:", &input)?;
            let mut agents = Vec::new();
            let mut seen = BTreeSet::new();
            for (key, record) in &rows {
                let id = key.strip_prefix("agent:").unwrap_or(key);
                let agent: AgentRecord = serde_json::from_value(record.value.clone())
                    .map_err(|e| RuntimeError::before_effect(e.into()))?;
                agent.validate().map_err(RuntimeError::before_effect)?;
                seen.insert(id.to_owned());
                agents.push(AgentController::agent_summary(&agent));
            }
            for (agent, _) in builtin_agents() {
                if !seen.contains(&agent.agent_id) {
                    agents.push(AgentController::agent_summary(&agent));
                }
            }
            let truncated = rows.len() == usize::from(input.limit);
            let next_after = if truncated {
                rows.last().map(|(key, _)| key.clone())
            } else {
                None
            };
            Ok(outcome(
                ctx,
                serde_json::to_value(AgentPage {
                    agents,
                    inventory: None,
                    next_after,
                    truncated,
                    outcome: MethodOutcome::Available,
                    reason: None,
                })
                .map_err(|e| RuntimeError::before_effect(e.into()))?,
            ))
        }
        "get_agent" => {
            let input: IdInput = parse(args)?;
            input.validate().map_err(RuntimeError::before_effect)?;
            let output = match controller.load_agent(&scope, &input.id)? {
                Some(agent) => {
                    let view = controller.agent_view(&scope, &agent)?;
                    AgentOutput::available(view, agent.revision)
                }
                None => AgentOutput::not_found("agent not found"),
            };
            Ok(outcome(
                ctx,
                serde_json::to_value(output).map_err(|e| RuntimeError::before_effect(e.into()))?,
            ))
        }
        "find_owner" => {
            let input: ComponentInput = parse(args)?;
            input.validate().map_err(RuntimeError::before_effect)?;
            let query = input.component_id.as_str();
            let component = if let Some(area) = controller.owned_resource(&scope, query)? {
                area
            } else if query.starts_with("plugin:")
                || query.starts_with("crate:")
                || query.starts_with("service:")
            {
                query.to_owned()
            } else if let Some(rest) = query.strip_prefix("crates/") {
                format!("crate:{}", rest.split('/').next().unwrap_or(rest))
            } else if query.contains('.') {
                format!("plugin:{}", query.split('.').next().unwrap_or(query))
            } else {
                let plugins = ctx.runtime.catalog().plugins();
                if plugins.iter().any(|plugin| plugin.id == query) {
                    format!("plugin:{query}")
                } else {
                    format!("crate:{query}")
                }
            };
            let output = match controller.owner_of(&scope, &component)? {
                Some(agent_id) => match controller.load_agent(&scope, &agent_id)? {
                    Some(agent) => {
                        let view = controller.agent_view(&scope, &agent)?;
                        AgentOutput::available(view, agent.revision)
                    }
                    None => AgentOutput::not_found("owner agent record not found"),
                },
                None if controller.builtin_bundle(query)?.is_some() => {
                    match controller.load_agent(&scope, query)? {
                        Some(agent) => {
                            let view = controller.agent_view(&scope, &agent)?;
                            AgentOutput::available(view, agent.revision)
                        }
                        None => AgentOutput::not_found("agent not found"),
                    }
                }
                None => AgentOutput::not_found("component has no owner"),
            };
            Ok(outcome(
                ctx,
                serde_json::to_value(output).map_err(|e| RuntimeError::before_effect(e.into()))?,
            ))
        }
        "submit_request" => submit_request(ctx, &controller, &scope, parse(args)?).await,
        "workflow_changed" => controller.workflow_event(ctx, parse(args)?).await,
        "timer_elapsed" => timer::elapsed(ctx, parse(args)?).await,
        "search_improvement" => search::improve(ctx, args).await,
        "search_step" => search::dispatch(ctx, args).await,
        "record_chat_turn" => chatbot::record(ctx, args),
        "rate_chat_turn" => {
            controller.require_owner_person(ctx.caller).await?;
            chatbot::feedback(ctx, args)
        }
        "get_chat_plan" => chatbot::inspect(ctx, args),
        "set_chat_plan" => {
            controller.require_owner_person(ctx.caller).await?;
            chatbot::control(ctx, args)
        }
        "get_workstack" => {
            let input: IdInput = parse(args)?;
            input.validate().map_err(RuntimeError::before_effect)?;
            let output = match controller.load_workstack(&scope, &input.id)? {
                Some((ws, _)) => {
                    serde_json::to_value(controller.summarize(&ws))
                        .map_err(|e| RuntimeError::before_effect(e.into()))?
                }
                None => serde_json::to_value(RunSummary {
                    workstack_id: input.id,
                    root_id: String::new(),
                    requestor_principal_id: ctx.caller.principal_id.clone(),
                    requestor_session_id: ctx.caller.session_id.clone(),
                    lead_agent_id: None,
                    lifecycle: WorkstackLifecycle::OutcomeUnknown,
                    agents_asked: Vec::new(),
                    phases: Vec::new(),
                    budget: min_budget()?,
                    evidence: Vec::new(),
                    result: None,
                    revision: 1,
                    created_at_unix_ms: 0,
                    updated_at_unix_ms: 0,
                    pending_reasons: Vec::new(),
                    outcome: Some(MethodOutcome::NotFound),
                    reason: Some("workstack not found".into()),
                })
                .map_err(|e| RuntimeError::before_effect(e.into()))?,
            };
            Ok(outcome(ctx, output))
        }
        "list_workstacks" => {
            let input: PageInput = parse(args)?;
            let rows = controller.page(&scope, "workstack:", &input)?;
            let mut workstacks = Vec::new();
            for (_, record) in &rows {
                let ws: WorkstackRecord = serde_json::from_value(record.value.clone())
                    .map_err(|e| RuntimeError::before_effect(e.into()))?;
                ws.validate().map_err(RuntimeError::before_effect)?;
                workstacks.push(controller.summarize(&ws));
            }
            let truncated = rows.len() == usize::from(input.limit);
            Ok(outcome(
                ctx,
                serde_json::to_value(WorkstackPage {
                    workstacks,
                    next_after: if truncated {
                        rows.last().map(|(key, _)| key.clone())
                    } else {
                        None
                    },
                    truncated,
                    outcome: MethodOutcome::Available,
                    reason: None,
                })
                .map_err(|e| RuntimeError::before_effect(e.into()))?,
            ))
        }
        "pause_workstack" | "resume_workstack" | "cancel_workstack" => {
            let input: RevisionInput = parse(args)?;
            workstack_transition(ctx, &controller, &scope, method, input).await
        }
        "add_notes" => {
            let input: StudyNotesInput = parse(args)?;
            if input.notes.iter().any(|note| note.source_locator.starts_with("component:")) {
                return Err(RuntimeError::denied("component study requires host source evidence"));
            }
            add_notes(ctx, &controller, &scope, input).await
        }
        "check_step" => controller.check_step(ctx, parse(args)?, false).await,
        "submit_step" => controller.check_step(ctx, parse(args)?, true).await,
        "set_step_goals" => set_step_goals(ctx, &controller, &scope, parse(args)?).await,
        "hold_agent" | "release_agent" | "disable_agent" => {
            agent_status_transition(ctx, &controller, &scope, method, parse(args)?).await
        }
        "correct_agent" => correct_agent(ctx, &controller, &scope, parse(args)?).await,
        "list_execution_roles" => {
            let input: PageInput = parse(args)?;
            let page = controller.list_role_views(&scope, &input)?;
            Ok(outcome(
                ctx,
                serde_json::to_value(page).map_err(|e| RuntimeError::before_effect(e.into()))?,
            ))
        }
        "get_execution_role" => {
            let input: IdInput = parse(args)?;
            input.validate().map_err(RuntimeError::before_effect)?;
            let output = match controller.load_role_view(&scope, &input.id)? {
                Some((view, revision)) => ExecutionRoleOutput {
                    outcome: MethodOutcome::Available,
                    role: Some(view),
                    revision: Some(revision),
                    reason: None,
                },
                None => ExecutionRoleOutput {
                    outcome: MethodOutcome::NotFound,
                    role: None,
                    revision: None,
                    reason: Some("execution role not found".into()),
                },
            };
            Ok(outcome(
                ctx,
                serde_json::to_value(output).map_err(|e| RuntimeError::before_effect(e.into()))?,
            ))
        }
        "list_utility_policies" => {
            let input: PageInput = parse(args)?;
            let page = controller.list_policy_views(&scope, &input)?;
            Ok(outcome(
                ctx,
                serde_json::to_value(page).map_err(|e| RuntimeError::before_effect(e.into()))?,
            ))
        }
        "get_utility_policy" => {
            let input: IdInput = parse(args)?;
            input.validate().map_err(RuntimeError::before_effect)?;
            let output = match controller.load_policy_view(&scope, &input.id)? {
                Some((view, revision)) => UtilityPolicyOutput {
                    outcome: MethodOutcome::Available,
                    policy: Some(view),
                    revision: Some(revision),
                    reason: None,
                },
                None => UtilityPolicyOutput {
                    outcome: MethodOutcome::NotFound,
                    policy: None,
                    revision: None,
                    reason: Some("utility policy not found".into()),
                },
            };
            Ok(outcome(
                ctx,
                serde_json::to_value(output).map_err(|e| RuntimeError::before_effect(e.into()))?,
            ))
        }
        "put_execution_role" => controller.put_role(ctx, parse(args)?).await,
        "disable_execution_role" => {
            controller
                .disable_definition(ctx, "role", parse(args)?)
                .await
        }
        "put_utility_policy" => controller.put_policy(ctx, parse(args)?).await,
        "disable_utility_policy" => {
            controller
                .disable_definition(ctx, "policy", parse(args)?)
                .await
        }
        "get_workstack_result" => workstack_result(ctx, &controller, &scope, parse(args)?),
        "list_pending_checkpoints" => {
            let input: PageInput = parse(args)?;
            let rows = controller.page(&scope, "checkpoint:", &input)?;
            let mut checkpoints = Vec::new();
            for (_, record) in &rows {
                let checkpoint: PendingCheckpointRecord = serde_json::from_value(record.value.clone())
                    .map_err(|e| RuntimeError::before_effect(e.into()))?;
                checkpoint.validate().map_err(RuntimeError::before_effect)?;
                if !checkpoint.consumed {
                    checkpoints.push(checkpoint);
                }
            }
            let truncated = rows.len() == usize::from(input.limit);
            Ok(outcome(
                ctx,
                serde_json::to_value(PendingCheckpointPage {
                    checkpoints,
                    next_after: if truncated {
                        rows.last().map(|(key, _)| key.clone())
                    } else {
                        None
                    },
                    truncated,
                    outcome: MethodOutcome::Available,
                    reason: None,
                })
                .map_err(|e| RuntimeError::before_effect(e.into()))?,
            ))
        }
        "resume_checkpoint" => controller.resume_agent_checkpoint(ctx, parse(args)?).await,
        "sync_component_owners" => controller.sync_component_owners(ctx).await,
        "list_agent_activity" => {
            let input: AgentActivityListInput = parse(args)?;
            input.validate().map_err(RuntimeError::before_effect)?;
            activity_list(ctx, &controller, &input)
        }
        "get_agent_activity" => {
            let input: AgentActivityIdInput = parse(args)?;
            input.validate().map_err(RuntimeError::before_effect)?;
            activity_get(ctx, &controller, &input)
        }
        other => Err(RuntimeError::unsupported_before_effect(format!(
            "unknown agents method {other}"
        ))),
    }
}

fn min_budget() -> Result<RunBudget, RuntimeError> {
    Ok(RunBudget {
        max_context_bytes: 1,
        reserved_output_bytes: 0,
        reserved_tool_bytes: 0,
        max_output_tokens: 1,
        max_cost_microunits: 1,
        max_tool_calls: 1,
        max_transitions: 1,
        deadline_unix_ms: now_ms().saturating_add(60_000),
    })
}

async fn submit_request(
    ctx: &BackendContext<'_>,
    controller: &AgentController<'_>,
    scope: &StateScope,
    input: SubmitIntentInput,
) -> Result<BackendOutcome, RuntimeError> {
    input.validate().map_err(RuntimeError::before_effect)?;
    let now = now_ms();
    let intent = input.intent.clone();
    if let Some(link) = &input.workflow_node {
        controller.validate_workflow_request(ctx, link, &input)?;
    }
    // An empty selector means no repository, not the root of a repository.
    // Only a named, standalone reasoning request can carry that scope.
    let reasoning_only = intent.resources.is_empty() && intent.read_only
        && input.agent_id.is_some() && input.component_id.is_none()
        && input.operation.is_none() && input.workflow_node.is_none() && input.coordination.is_none();
    if intent.goal.trim().is_empty()
        || intent.success_evidence.is_empty()
        || intent.project_id.trim().is_empty()
        || (intent.resources.is_empty() && !reasoning_only)
    {
        return Ok(outcome(
            ctx,
            serde_json::to_value(RunSummary {
                workstack_id: String::new(),
                root_id: String::new(),
                requestor_principal_id: ctx.caller.principal_id.clone(),
                requestor_session_id: ctx.caller.session_id.clone(),
                lead_agent_id: None,
                lifecycle: WorkstackLifecycle::NeedsReview,
                agents_asked: Vec::new(),
                phases: Vec::new(),
                budget: intent.budget,
                evidence: Vec::new(),
                result: None,
                revision: 1,
                created_at_unix_ms: now,
                updated_at_unix_ms: now,
                pending_reasons: vec!["intent_required_fields_missing".into()],
                outcome: Some(MethodOutcome::NeedsReview),
                reason: Some("intent needs goal, typed success evidence, project and resource scope".into()),
            })
            .map_err(|e| RuntimeError::before_effect(e.into()))?,
        ));
    }
    intent.budget.validate(now).map_err(RuntimeError::before_effect)?;
    let root_workstack_id = format!("workstack:{}", Uuid::new_v4());
    let root_reservation_id = format!("root:{root_workstack_id}");
    let root = input.workflow_node.as_ref().map_or_else(
        || root_workstack_id.clone(), |link| link.root_id.clone(),
    );
    let mut root_guard = match controller.reserve_root_budget_guard(
        ctx.caller,
        &root,
        "agents",
        &root_reservation_id,
        1,
        1,
        0,
    ) {
        Ok(guard) => Some(guard),
        Err(error) => {
        return Ok(outcome(
            ctx,
            serde_json::to_value(RunSummary {
                workstack_id: String::new(),
                root_id: String::new(),
                requestor_principal_id: ctx.caller.principal_id.clone(),
                requestor_session_id: ctx.caller.session_id.clone(),
                lead_agent_id: None,
                lifecycle: WorkstackLifecycle::NeedsReview,
                agents_asked: Vec::new(),
                phases: Vec::new(),
                budget: intent.budget,
                evidence: Vec::new(),
                result: None,
                revision: 1,
                created_at_unix_ms: now,
                updated_at_unix_ms: now,
                pending_reasons: vec!["shared_root_budget_exhausted".into()],
                outcome: Some(MethodOutcome::NeedsReview),
                reason: Some(error.message().to_owned()),
            })
            .map_err(|e| RuntimeError::before_effect(e.into()))?,
            ));
        }
    };
    for resource in &intent.resources {
        recipes::validate_resource_selector(resource).map_err(RuntimeError::before_effect)?;
    }
    if intent.budget.deadline_unix_ms <= now {
        return Ok(outcome(
            ctx,
            serde_json::to_value(RunSummary {
                workstack_id: String::new(),
                root_id: String::new(),
                requestor_principal_id: ctx.caller.principal_id.clone(),
                requestor_session_id: ctx.caller.session_id.clone(),
                lead_agent_id: None,
                lifecycle: WorkstackLifecycle::NeedsReview,
                agents_asked: Vec::new(),
                phases: Vec::new(),
                budget: intent.budget,
                evidence: Vec::new(),
                result: None,
                revision: 1,
                created_at_unix_ms: now,
                updated_at_unix_ms: now,
                pending_reasons: vec!["budget_deadline_expired".into()],
                outcome: Some(MethodOutcome::NeedsReview),
                reason: Some("request budget deadline has expired".into()),
            })
            .map_err(|e| RuntimeError::before_effect(e.into()))?,
        ));
    }
    if !reasoning_only && let Some(agent) = input.agent_id.as_deref() {
        controller.refresh_specialist(ctx, agent)?;
    }
    let (lead, provenance) = controller.select_lead(ctx, scope, &input, &intent, &root_workstack_id).await?;
    if reasoning_only && lead.as_ref().is_some_and(|agent|
        !agent.components.is_empty() || input.agent_id.as_ref() != Some(&agent.agent_id)
    ) {
        return Err(RuntimeError::denied("component ownership or handover requires an explicit resource scope"));
    }
    if let Some(link) = &input.workflow_node
        && lead.as_ref().is_none_or(|agent| agent.definition_version != link.definition_version
            || input.agent_id.as_deref() != Some(agent.agent_id.as_str()))
    {
        return Err(RuntimeError::review("workflow lead or pinned version changed"));
    }
    let selection_outcome = Some(provenance.outcome.clone());
    let mut decision = Some(provenance);
    let Some(lead) = lead else {
        let outcome_name = selection_outcome
            .clone()
            .unwrap_or_else(|| "no_authorized_candidate".into());
        let mut workstack_id_out = String::new();
        let mut root_id_out = String::new();
        let mut no_lead_root_commit_failed = false;
        if let Some(decision_value) = decision.clone() {
            let failed_id = root_workstack_id.clone();
            let failed = WorkstackRecord {
                workstack_id: failed_id.clone(),
                intent: intent.clone(),
                requestor_principal_id: ctx.caller.principal_id.clone(),
                requestor_session_id: ctx.caller.session_id.clone(),
                lead_agent_id: None,
                named_agent_id: input.agent_id.clone(),
                component_id: input.component_id.clone(),
                coordination: input.coordination.clone(),
                replies: Vec::new(),
                agents_asked: Vec::new(),
                phases: Vec::new(),
                budget: intent.budget.clone(),
                evidence: Vec::new(),
                result: None,
                lifecycle: WorkstackLifecycle::NeedsReview,
                root_id: root.clone(),
                depth: 0,
                expansion_count: 0,
                pending_reasons: vec![outcome_name.clone()],
                workflow_refs: Vec::new(),
                ask_refs: Vec::new(),
                decision: Some(decision_value),
                decision_history: Vec::new(),
                created_at_unix_ms: now,
                updated_at_unix_ms: now,
                revision: 1,
            };
            if failed.validate().is_ok() {
                if let Ok(writer) = controller.core().orchestration_writer(
                    ctx.operation,
                    AGENT_DOMAIN,
                    &workstack_key(&failed_id),
                ) {
                    if controller
                        .core()
                        .orchestration_cas(
                            &writer,
                            None,
                            serde_json::to_value(&failed)
                                .map_err(|e| RuntimeError::before_effect(e.into()))?,
                        )
                        .is_ok()
                    {
                        if let Some(guard) = root_guard.take() {
                            if let Err(error) = guard.commit() {
                                no_lead_root_commit_failed = true;
                                tracing::warn!(%error, "root budget commit failed after failed selection workstack commit");
                            }
                        }
                        workstack_id_out = failed_id.clone();
                        root_id_out = root.clone();
                    }
                }
            }
        }
        if workstack_id_out.is_empty() {
            drop(root_guard.take());
            root_id_out = String::new();
        }
        return Ok(outcome(
            ctx,
            serde_json::to_value(RunSummary {
                workstack_id: workstack_id_out,
                root_id: root_id_out,
                requestor_principal_id: ctx.caller.principal_id.clone(),
                requestor_session_id: ctx.caller.session_id.clone(),
                lead_agent_id: None,
                lifecycle: WorkstackLifecycle::NeedsReview,
                agents_asked: Vec::new(),
                phases: Vec::new(),
                budget: intent.budget,
                evidence: Vec::new(),
                result: None,
                revision: 1,
                created_at_unix_ms: now,
                updated_at_unix_ms: now,
                pending_reasons: {
                    let mut reasons = vec![outcome_name.clone()];
                    if no_lead_root_commit_failed {
                        reasons.push("root_budget_commit_failed".into());
                    }
                    reasons
                },
                outcome: Some(MethodOutcome::NeedsReview),
                reason: Some(if no_lead_root_commit_failed {
                    format!("no authorized lead selected: {outcome_name}; root budget commit failed")
                } else {
                    format!("no authorized lead selected: {outcome_name}")
                }),
            })
            .map_err(|e| RuntimeError::before_effect(e.into()))?,
        ));
    };
    if lead.agent_id == "search" {
        return Err(RuntimeError::review("search uses the numeric mounted search step"));
    }
    if !lead.accepts_new_messages() {
        return Ok(outcome(
            ctx,
            serde_json::to_value(synthetic_summary(
                ctx,
                "lead agent is disabled, retired or unavailable",
                MethodOutcome::Refused,
            ))
            .map_err(|e| RuntimeError::before_effect(e.into()))?,
        ));
    }
    if !controller.takes_requests(scope, &lead.agent_id)? {
        return Ok(outcome(
            ctx,
            serde_json::to_value(synthetic_summary(
                ctx,
                "the agent failed five times in a row and rests; it gets one trial request at a time",
                MethodOutcome::Refused,
            ))
            .map_err(|e| RuntimeError::before_effect(e.into()))?,
        ));
    }
    let mut resolved_component = input.component_id.clone();
    for resource in &intent.resources {
        if let Some(area) = controller.owned_resource(scope, resource)?
            && lead.components.contains(&area)
        {
            resolved_component = Some(area);
            break;
        }
    }
    controller.ensure_builtins_if_agent(ctx.operation, &lead.agent_id)?;
    let workstack_id = root_workstack_id.clone();
    let mut agent_envelope = controller.load_agent_record_envelope(scope, &lead.agent_id)?;
    let mut lead_agent = controller
        .load_agent(scope, &lead.agent_id)?
        .ok_or_else(|| refused("lead agent disappeared"))?;
    if lead_agent.revision != lead.revision {
        return Err(RuntimeError::review("authorization_changed"));
    }
    if lead_agent.open_request_count >= step::MAX_AGENT_REQUESTS {
        return Err(RuntimeError::review("lead agent is at capacity"));
    }
    let sequence = lead_agent.next_message_sequence;
    lead_agent.next_message_sequence = sequence
        .checked_add(1)
        .ok_or_else(|| refused("message sequence exhausted"))?;
    lead_agent.open_request_count = lead_agent.open_request_count.saturating_add(1);
    lead_agent.revision = lead_agent
        .revision
        .checked_add(1)
        .ok_or_else(|| refused("agent revision exhausted"))?;
    lead_agent.updated_at_unix_ms = now;
    lead_agent.validate().map_err(RuntimeError::before_effect)?;
    let message = MessageRecord {
        message_id: format!("message:{}:{}", lead.agent_id, sequence),
        agent_id: lead.agent_id.clone(),
        sequence,
        sender: ctx.caller.principal_id.clone(),
        kind: AgentMessageKind::Request,
        workstack_id: Some(workstack_id.clone()),
        root_id: Some(root.clone()),
        budget_share: Some(decision.as_ref().map(|d| d.budget_allocation.clone())
            .unwrap_or_else(|| intent.budget.clone())),
        scope: Some(MessageScope {
            project_id: intent.project_id.clone(),
            resources: intent.resources.clone(),
            read_only: intent.read_only,
        }),
        evidence_wanted: intent.success_evidence.clone(),
        text_ref: input.text_ref,
        payload: controller.request_payload(ctx, &lead_agent, &intent, input.operation).await?,
        reply_to: None,
        receipts: Vec::new(),
        missing_evidence: Vec::new(),
        depth: 0,
        read: false,
        created_at_unix_ms: now,
        revision: 1,
    };
    message.validate().map_err(RuntimeError::before_effect)?;
    if let (Some(decision), Some(pin)) = (
        decision.as_mut(), message.payload["operation_pin"].as_str(),
    ) {
        decision.chosen_pins.push(pin.to_owned());
    }
    let pinned_budget = decision.as_ref().map(|d| d.budget_allocation.clone())
        .unwrap_or_else(|| intent.budget.clone());
    let workstack = WorkstackRecord {
        workstack_id: workstack_id.clone(),
        intent: input.intent,
        requestor_principal_id: ctx.caller.principal_id.clone(),
        requestor_session_id: ctx.caller.session_id.clone(),
        lead_agent_id: Some(lead.agent_id.clone()),
        named_agent_id: input.agent_id.clone(),
        component_id: resolved_component,
        coordination: input.coordination.clone(),
        replies: Vec::new(),
        agents_asked: Vec::new(),
        phases: vec![WorkstackPhase {
            phase_id: "phase-1".into(),
            name: "initial".into(),
            status: "accepted".into(),
            lead_agent_id: Some(lead.agent_id.clone()),
            task_ids: Vec::new(),
            receipts: Vec::new(),
        }],
        budget: pinned_budget,
        evidence: Vec::new(),
        result: None,
        lifecycle: WorkstackLifecycle::Led,
        root_id: root,
        depth: 0,
        expansion_count: 1,
        pending_reasons: Vec::new(),
        workflow_refs: input.workflow_node.iter().map(|link| format!("parent_run:{}", link.run_id)).collect(),
        ask_refs: Vec::new(),
        decision,
        decision_history: Vec::new(),
        created_at_unix_ms: now,
        updated_at_unix_ms: now,
        revision: 1,
    };
    workstack.validate().map_err(RuntimeError::before_effect)?;
    let writer = controller
        .core()
        .orchestration_writer(ctx.operation, AGENT_DOMAIN, &workstack_key(&workstack_id))
        .map_err(RuntimeError::before_effect)?;
    let mut updates = vec![
        OrchestrationRecordUpdate {
            key: workstack_key(&workstack_id),
            expected_revision: None,
            value: serde_json::to_value(&workstack)
                .map_err(|e| RuntimeError::before_effect(e.into()))?,
        },
        OrchestrationRecordUpdate {
            key: message_key(&lead.agent_id, sequence),
            expected_revision: None,
            value: serde_json::to_value(&message)
                .map_err(|e| RuntimeError::before_effect(e.into()))?,
        },
        OrchestrationRecordUpdate {
            key: agent_key(&lead.agent_id),
            expected_revision: agent_envelope.as_ref().map(|r| r.revision),
            value: serde_json::to_value(&lead_agent)
                .map_err(|e| RuntimeError::before_effect(e.into()))?,
        },
    ];
    // If the lead was a builtin materialized in the same action, include its
    // definition version in the creation bundle.
    if agent_envelope.is_none() {
        if let Some((_, version)) = controller.builtin_bundle(&lead.agent_id)? {
            updates.push(OrchestrationRecordUpdate {
                key: agent_version_key(&lead.agent_id, version.version),
                expected_revision: None,
                value: serde_json::to_value(&version)
                    .map_err(|e| RuntimeError::before_effect(e.into()))?,
            });
        }
    }
    if let Some(trial) = controller.trial_update(ctx, &lead.agent_id)? { updates.push(trial); }
    agent_envelope.take();
    controller
        .core()
        .orchestration_cas_records(&writer, updates)
        .map_err(RuntimeError::before_effect)?;
    let mut root_budget_commit_failed = false;
    if let Some(guard) = root_guard.take() {
        if let Err(error) = guard.commit() {
            root_budget_commit_failed = true;
            tracing::warn!(%error, "root budget reservation commit failed after workstack commit");
        }
    }
    for (kind, status) in [
        (AgentActivityKind::RequestAccepted, "accepted"),
        (AgentActivityKind::WorkstackCreated, "led"),
        (AgentActivityKind::MessageQueued, "unread"),
    ] {
        let draft = ActivityDraft {
            workstack_id: Some(workstack_id.clone()),
            message_id: Some(message.message_id.clone()),
            step_digest: lead_agent.step_digest.clone(),
            detail: json!({"component_id": input.component_id.clone(), "lead_agent_id": lead.agent_id.clone()}),
            ..ActivityDraft::default()
        };
        if let Err(error) = controller.append_activity(ctx, &lead.agent_id, kind, status, draft) {
            tracing::warn!(agent_id = %lead.agent_id, %error, "agent activity append failed");
        }
    }
    if let Some(decision) = &workstack.decision {
        let draft = ActivityDraft {
            workstack_id: Some(workstack_id.clone()),
            detail: json!({
                "outcome": decision.outcome,
                "chosen_agent_id": decision.chosen_agent_id,
                "candidate_count": decision.candidates_considered.len(),
                "decision_revision": decision.decision_revision,
            }),
            ..ActivityDraft::default()
        };
        let _ = controller.append_activity(
            ctx,
            &lead.agent_id,
            AgentActivityKind::Other,
            "lead_selection",
            draft,
        );
    }
    let committed = controller
        .load_workstack(scope, &workstack_id)?
        .map(|(ws, _)| ws)
        .unwrap_or(workstack.clone());
    if root_budget_commit_failed {
        let mut blocked = committed;
        blocked.pending_reasons.push("root_budget_commit_failed".into());
        blocked.lifecycle = WorkstackLifecycle::NeedsReview;
        inbox::save_request(ctx, &mut blocked)?;
    } else {
        if let Err(error) = controller.drain_request(ctx, &workstack_id).await {
            tracing::warn!(%error, "committed agent request remains available for review");
        }
    }
    let final_ws = controller.load_workstack(scope, &workstack_id)?
        .ok_or_else(|| RuntimeError::unknown(anyhow::anyhow!("committed request missing")))?.0;
    Ok(outcome(
        ctx,
        serde_json::to_value(controller.summarize(&final_ws))
            .map_err(|e| RuntimeError::before_effect(e.into()))?,
    ))
}

async fn workstack_transition(
    ctx: &BackendContext<'_>,
    controller: &AgentController<'_>,
    scope: &StateScope,
    method: &str,
    input: RevisionInput,
) -> Result<BackendOutcome, RuntimeError> {
    input.validate().map_err(RuntimeError::before_effect)?;
    let Some((mut ws, _)) = controller.load_workstack(scope, &input.id)? else {
        return Ok(outcome(
            ctx,
            serde_json::to_value(synthetic_summary(
                ctx,
                "workstack not found",
                MethodOutcome::NotFound,
            ))
            .map_err(|e| RuntimeError::before_effect(e.into()))?,
        ));
    };
    if ws.revision != input.expected_revision {
        return Ok(outcome(
            ctx,
            serde_json::to_value(synthetic_summary(
                ctx,
                "workstack revision conflict",
                MethodOutcome::Refused,
            ))
            .map_err(|e| RuntimeError::before_effect(e.into()))?,
        ));
    }
    if ws.is_terminal() || (method == "resume_workstack" && ws.lifecycle != WorkstackLifecycle::Paused)
        || (method == "pause_workstack" && !matches!(ws.lifecycle,
            WorkstackLifecycle::Led | WorkstackLifecycle::Working | WorkstackLifecycle::Accepted))
    {
        return Ok(outcome(
            ctx,
            serde_json::to_value(synthetic_summary(
                ctx,
                "workstack cannot accept this transition",
                MethodOutcome::Refused,
            ))
            .map_err(|e| RuntimeError::before_effect(e.into()))?,
        ));
    }
    let mut updates = Vec::new();
    let (fence, _) = inbox::TurnFence::load(ctx, &ws)?;
    if fence.in_flight && (fence.epoch != *inbox::EPOCH || fence.deadline <= now_ms()) {
        ws.lifecycle = WorkstackLifecycle::OutcomeUnknown;
        ws.pending_reasons = vec!["original_receipt_required".into()];
        inbox::save_request(ctx, &mut ws)?;
        return Ok(outcome(ctx, json!(controller.summarize(&ws))));
    }
    if timer::interrupt(ctx, &mut ws, &mut updates)? {
        updates.push(inbox::change(&mut ws)?);
        inbox::append(ctx, updates)?;
        return Ok(outcome(ctx, json!(controller.summarize(&ws))));
    }
    ws.lifecycle = match method {
        "pause_workstack" => WorkstackLifecycle::Paused,
        "resume_workstack" => WorkstackLifecycle::Working,
        "cancel_workstack" => WorkstackLifecycle::Cancelled,
        _ => return Err(RuntimeError::unsupported_before_effect("unknown workstack control")),
    };
    if method == "cancel_workstack" {
        ws.pending_reasons.push("dispatch_stopped_no_rollback".into());
    }
    ws.revision = ws
        .revision
        .checked_add(1)
        .ok_or_else(|| refused("workstack revision exhausted"))?;
    ws.updated_at_unix_ms = now_ms();
    ws.validate().map_err(RuntimeError::before_effect)?;
    updates.push(inbox::update(workstack_key(&ws.workstack_id), Some(input.expected_revision), &ws)?);
    timer::control(ctx, &ws, &mut updates)?;
    inbox::append(ctx, updates)?;
    if let Some(agent_id) = ws.lead_agent_id.as_deref() {
        let draft = ActivityDraft {
            workstack_id: Some(ws.workstack_id.clone()),
            detail: json!({"method": method, "lifecycle": ws.lifecycle.as_str()}),
            ..ActivityDraft::default()
        };
        let _ = controller.append_activity(
            ctx,
            agent_id,
            AgentActivityKind::WorkstackStateChanged,
            ws.lifecycle.as_str(),
            draft,
        );
    }
    Ok(outcome(
        ctx,
        serde_json::to_value(controller.summarize(&ws))
            .map_err(|e| RuntimeError::before_effect(e.into()))?,
    ))
}

async fn add_notes(
    ctx: &BackendContext<'_>,
    controller: &AgentController<'_>,
    scope: &StateScope,
    input: StudyNotesInput,
) -> Result<BackendOutcome, RuntimeError> {
    input.validate().map_err(RuntimeError::before_effect)?;
    let Some(record) = controller.load_agent_record_envelope(scope, &input.agent_id)? else {
        return Ok(outcome(
            ctx,
            serde_json::to_value(AgentOutput::not_found("agent not found"))
                .map_err(|e| RuntimeError::before_effect(e.into()))?,
        ));
    };
    let mut agent: AgentRecord = serde_json::from_value(record.value.clone())
        .map_err(|e| RuntimeError::before_effect(e.into()))?;
    specialist::retire_study_notes(&mut agent, &input);
    for note in input.notes {
        if !agent.notes.iter().any(|existing| {
            existing.source_locator == note.source_locator && existing.digest == note.digest
        }) {
            agent.notes.push(StudyNoteRecord {
                source_locator: note.source_locator,
                digest: note.digest,
                lines: note.lines,
                notes: note.notes,
                added_at_unix_ms: now_ms(),
            });
        }
    }
    agent.notes_revision = agent.notes_revision.saturating_add(1);
    agent.revision = agent.revision.checked_add(1).ok_or_else(|| refused("agent revision exhausted"))?;
    agent.updated_at_unix_ms = now_ms();
    agent.validate().map_err(RuntimeError::before_effect)?;
    let writer = controller
        .core()
        .orchestration_writer(ctx.operation, AGENT_DOMAIN, &agent_key(&agent.agent_id))
        .map_err(RuntimeError::before_effect)?;
    controller
        .core()
        .orchestration_cas(
            &writer,
            Some(record.revision),
            serde_json::to_value(&agent).map_err(|e| RuntimeError::before_effect(e.into()))?,
        )
        .map_err(RuntimeError::before_effect)?;
    let draft = ActivityDraft {
        detail: json!({"note_count": agent.notes.len(), "notes_revision": agent.notes_revision}),
        ..ActivityDraft::default()
    };
    let _ = controller.append_activity(
        ctx,
        &agent.agent_id,
        AgentActivityKind::StudyNoteAdded,
        "committed",
        draft,
    );
    let view = controller.agent_view(scope, &agent)?;
    Ok(outcome(
        ctx,
        serde_json::to_value(AgentOutput::available(view, agent.revision))
            .map_err(|e| RuntimeError::before_effect(e.into()))?,
    ))
}

async fn set_step_goals(
    ctx: &BackendContext<'_>,
    controller: &AgentController<'_>,
    scope: &StateScope,
    input: StepGoalsInput,
) -> Result<BackendOutcome, RuntimeError> {
    input.validate().map_err(RuntimeError::before_effect)?;
    controller.require_owner_person(ctx.caller).await?;
    match input.agent_id.as_deref() {
        Some(lead::CHOICE_ID) => controller.set_lead_goals(ctx, scope, input).await,
        Some(chatbot::PLAN_ID) => controller.set_chat_goals(ctx, scope, input).await,
        _ => controller.store_step_goals(ctx, scope, input).await,
    }
}

async fn agent_status_transition(
    ctx: &BackendContext<'_>,
    controller: &AgentController<'_>,
    scope: &StateScope,
    method: &str,
    input: RevisionInput,
) -> Result<BackendOutcome, RuntimeError> {
    input.validate().map_err(RuntimeError::before_effect)?;
    controller.require_owner_person(ctx.caller).await?;
    let Some(record) = controller.load_agent_record_envelope(scope, &input.id)? else {
        return Ok(outcome(
            ctx,
            serde_json::to_value(AgentOutput::not_found("agent not found"))
                .map_err(|e| RuntimeError::before_effect(e.into()))?,
        ));
    };
    let mut agent: AgentRecord = serde_json::from_value(record.value.clone())
        .map_err(|e| RuntimeError::before_effect(e.into()))?;
    if agent.status == AgentStatus::Retired || agent.revision != input.expected_revision {
        return Ok(outcome(
            ctx,
            serde_json::to_value(AgentOutput::refused("agent retired or revision conflict"))
                .map_err(|e| RuntimeError::before_effect(e.into()))?,
        ));
    }
    match method {
        "hold_agent" => {
            agent.status = AgentStatus::Held;
            agent.held_version = Some(agent.definition_version);
        }
        "release_agent" => {
            agent.status = AgentStatus::Active;
            agent.held_version = None;
        }
        "disable_agent" => {
            agent.status = AgentStatus::Disabled;
        }
        _ => return Err(RuntimeError::unsupported_before_effect("unknown agent status method")),
    }
    agent.revision = agent.revision.checked_add(1).ok_or_else(|| refused("agent revision exhausted"))?;
    agent.updated_at_unix_ms = now_ms();
    agent.validate().map_err(RuntimeError::before_effect)?;
    let writer = controller
        .core()
        .orchestration_writer(ctx.operation, AGENT_DOMAIN, &agent_key(&agent.agent_id))
        .map_err(RuntimeError::before_effect)?;
    let mut updates = vec![inbox::update(agent_key(&agent.agent_id), Some(input.expected_revision), &agent)?];
    if let Some(pin) = controller.hold_step(&agent)? { updates.push(pin); }
    controller.core().orchestration_cas_records(&writer, updates)?;
    let (kind, status) = match method {
        "hold_agent" => (AgentActivityKind::Held, "held"),
        "release_agent" => (AgentActivityKind::Released, "released"),
        _ => (AgentActivityKind::Disabled, "disabled"),
    };
    let draft = ActivityDraft {
        detail: json!({"status": agent.status.as_str(), "held_version": agent.held_version}),
        ..ActivityDraft::default()
    };
    let _ = controller.append_activity(ctx, &agent.agent_id, kind, status, draft);
    let view = controller.agent_view(scope, &agent)?;
    Ok(outcome(
        ctx,
        serde_json::to_value(AgentOutput::available(view, agent.revision))
            .map_err(|e| RuntimeError::before_effect(e.into()))?,
    ))
}

async fn correct_agent(
    ctx: &BackendContext<'_>,
    controller: &AgentController<'_>,
    scope: &StateScope,
    input: CorrectAgentInput,
) -> Result<BackendOutcome, RuntimeError> {
    input.validate().map_err(RuntimeError::before_effect)?;
    controller.require_owner_person(ctx.caller).await?;
    let Some(record) = controller.load_agent_record_envelope(scope, &input.agent_id)? else {
        return Ok(outcome(
            ctx,
            serde_json::to_value(AgentOutput::not_found("agent not found"))
                .map_err(|e| RuntimeError::before_effect(e.into()))?,
        ));
    };
    let mut agent: AgentRecord = serde_json::from_value(record.value.clone())
        .map_err(|e| RuntimeError::before_effect(e.into()))?;
    if agent.status == AgentStatus::Retired || agent.revision != input.expected_revision {
        return Ok(outcome(
            ctx,
            serde_json::to_value(AgentOutput::refused("agent retired or revision conflict"))
                .map_err(|e| RuntimeError::before_effect(e.into()))?,
        ));
    }
    if let Some(components) = &input.components {
        agent.components = components.clone();
    }
    if let Some(role) = &input.role {
        agent.role = role.clone();
    }
    let old_version = agent.definition_version;
    let old_definition = controller
        .load_agent_version(scope, &agent.agent_id, old_version)?;
    let next_version = old_version.checked_add(1).ok_or_else(|| refused("definition version exhausted"))?;
    let mut definition = match old_definition {
        Some(version) => AgentDefinition {
            agent_id: version.agent_id,
            version: next_version,
            content_digest: String::new(),
            name: input.name.clone().unwrap_or(version.name),
            purpose: input.purpose.clone().unwrap_or(version.purpose),
            status: RecipeStatus::Enabled,
            components: agent.components.clone(),
            neighbours: version.neighbours,
            source_refs: version.source_refs,
            piece_refs: version.piece_refs,
            input_contract: version.input_contract,
            output_contract: version.output_contract,
            execution_role_id: version.execution_role_id,
            required_operations: version.required_operations,
            origin: version.origin,
        },
        None => AgentDefinition {
            agent_id: agent.agent_id.clone(),
            version: next_version,
            content_digest: String::new(),
            name: input.name.clone().unwrap_or_else(|| agent.agent_id.clone()),
            purpose: input.purpose.clone().unwrap_or_else(|| "corrected agent".into()),
            status: RecipeStatus::Enabled,
            components: agent.components.clone(),
            neighbours: Vec::new(),
            source_refs: vec![SourceRef {
                source_id: format!("owner:correction:{}", agent.agent_id),
                revision: old_version.to_string(),
                content_digest: input.reason.clone(),
                trust: "owner_correction".into(),
                access_scope: "catalog_visible".into(),
            }],
            piece_refs: Vec::new(),
            input_contract: json!({"type": "object"}),
            output_contract: json!({"type": "object"}),
            execution_role_id: Some(agent.role.clone()),
            required_operations: Vec::new(),
            origin: op_agents::recipes::AgentOrigin::CreatedFor,
        },
    };
    definition
        .seal()
        .map_err(RuntimeError::before_effect)?;
    definition.validate().map_err(RuntimeError::before_effect)?;
    let version_record = AgentVersion::from_definition(&definition, Some(old_version), input.reason.clone());
    version_record.validate().map_err(RuntimeError::before_effect)?;
    agent.definition_version = next_version;
    agent.revision = agent.revision.checked_add(1).ok_or_else(|| refused("agent revision exhausted"))?;
    agent.updated_at_unix_ms = now_ms();
    agent.validate().map_err(RuntimeError::before_effect)?;
    let writer = controller
        .core()
        .orchestration_writer(ctx.operation, AGENT_DOMAIN, &agent_key(&agent.agent_id))
        .map_err(RuntimeError::before_effect)?;
    controller
        .core()
        .orchestration_cas_records(
            &writer,
            vec![
                OrchestrationRecordUpdate {
                    key: agent_key(&agent.agent_id),
                    expected_revision: Some(input.expected_revision),
                    value: serde_json::to_value(&agent)
                        .map_err(|e| RuntimeError::before_effect(e.into()))?,
                },
                OrchestrationRecordUpdate {
                    key: agent_version_key(&agent.agent_id, next_version),
                    expected_revision: None,
                    value: serde_json::to_value(&version_record)
                        .map_err(|e| RuntimeError::before_effect(e.into()))?,
                },
            ],
        )
        .map_err(RuntimeError::before_effect)?;
    let draft = ActivityDraft {
        detail: json!({"definition_version": next_version, "reason_present": !input.reason.is_empty()}),
        ..ActivityDraft::default()
    };
    let _ = controller.append_activity(
        ctx,
        &agent.agent_id,
        AgentActivityKind::DefinitionVersionChanged,
        "corrected",
        draft,
    );
    let view = controller.agent_view(scope, &agent)?;
    Ok(outcome(
        ctx,
        serde_json::to_value(AgentOutput::available(view, agent.revision))
            .map_err(|e| RuntimeError::before_effect(e.into()))?,
    ))
}

fn workstack_result(
    ctx: &BackendContext<'_>,
    controller: &AgentController<'_>,
    scope: &StateScope,
    input: IdInput,
) -> Result<BackendOutcome, RuntimeError> {
    input.validate().map_err(RuntimeError::before_effect)?;
    let output = match controller.load_workstack(scope, &input.id)? {
        None => WorkstackResultOutput::not_satisfied(
            input.id,
            "workstack not found",
            Vec::new(),
            Vec::new(),
        ),
        Some((ws, _)) => {
            let effect_refs = ws
                .evidence
                .iter()
                .map(|e| e.reference.clone())
                .collect::<Vec<_>>();
            let missing = ws
                .evidence
                .iter()
                .filter(|e| !e.satisfied)
                .map(|e| e.reference.clone())
                .collect::<Vec<_>>();
            if ws.lifecycle == WorkstackLifecycle::Satisfied {
                let receipt_refs = ws
                    .result
                    .as_ref()
                    .map(|r| r.receipt_refs.clone())
                    .unwrap_or_default();
                let classification = if ws.result.as_ref().is_some_and(|r| r.reasoning_unverified) {
                    // A model's answer: its receipt shows who answered, not that it is right.
                    ReasoningUnverified::ProviderCompletedUnverified
                } else if receipt_refs.is_empty() {
                    ReasoningUnverified::Withheld
                } else {
                    ReasoningUnverified::ReceiptGrounded
                };
                WorkstackResultOutput {
                    workstack_id: ws.workstack_id.clone(),
                    result: ReasoningResult::Available {
                        result: json!({
                            "outcome": ws.result.as_ref().map(|r| r.outcome.as_str()).unwrap_or("satisfied"),
                            "summary": ws.result.as_ref().map(|r| r.summary.as_str()).unwrap_or(""),
                        }),
                        reasoning_unverified: classification,
                        receipt_refs,
                    },
                    reasoning_unverified: classification != ReasoningUnverified::ReceiptGrounded,
                    classification,
                    notes: vec!["reasoning classification is derived only from recorded receipt evidence".into()],
                }
            } else if !missing.is_empty() {
                WorkstackResultOutput::not_satisfied(
                    ws.workstack_id.clone(),
                    "requested evidence is not satisfied",
                    missing,
                    effect_refs,
                )
            } else {
                WorkstackResultOutput::pending(
                    ws.workstack_id.clone(),
                    "work is not complete",
                )
            }
        }
    };
    Ok(outcome(
        ctx,
        serde_json::to_value(output).map_err(|e| RuntimeError::before_effect(e.into()))?,
    ))
}

fn synthetic_summary(
    ctx: &BackendContext<'_>,
    reason: &str,
    outcome: MethodOutcome,
) -> RunSummary {
    RunSummary {
        workstack_id: String::new(),
        root_id: String::new(),
        requestor_principal_id: ctx.caller.principal_id.clone(),
        requestor_session_id: ctx.caller.session_id.clone(),
        lead_agent_id: None,
        lifecycle: WorkstackLifecycle::OutcomeUnknown,
        agents_asked: Vec::new(),
        phases: Vec::new(),
        budget: RunBudget {
            max_context_bytes: 1,
            reserved_output_bytes: 0,
            reserved_tool_bytes: 0,
            max_output_tokens: 1,
            max_cost_microunits: 1,
            max_tool_calls: 1,
            max_transitions: 1,
            deadline_unix_ms: now_ms(),
        },
        evidence: Vec::new(),
        result: None,
        revision: 1,
        created_at_unix_ms: now_ms(),
        updated_at_unix_ms: now_ms(),
        pending_reasons: vec![reason.to_owned()],
        outcome: Some(outcome),
        reason: Some(reason.to_owned()),
    }
}

fn activity_list(
    ctx: &BackendContext<'_>,
    controller: &AgentController<'_>,
    input: &AgentActivityListInput,
) -> Result<BackendOutcome, RuntimeError> {
    let scope = AgentController::activity_scope(ctx.caller);
    let store = ctx.runtime.chat().episode_store();
    let cozo = store.list_agent_activity(
        &scope,
        &input.agent_id,
        input.after_sequence,
        usize::from(input.limit),
    );
    let (mut activities, source) = match cozo {
        Ok(rows) if !rows.is_empty() => (
            rows.into_iter()
                .map(AgentController::activity_from_row)
                .collect::<Vec<_>>(),
            "cozo",
        ),
        Ok(_) => (Vec::new(), "empty"),
        Err(error) => {
            tracing::warn!(agent_id = %input.agent_id, %error, "Cozo agent activity read failed; using core");
            (Vec::new(), "error")
        }
    };
    if activities.is_empty() {
        let private = ctx.caller.private_scope();
        let prefix = format!("agent_activity:{}:", input.agent_id);
        let after_key = input
            .after_sequence
            .map(|sequence| agent_activity_key(&input.agent_id, sequence));
        let rows = controller
            .core()
            .orchestration_list(
                &private,
                AGENT_DOMAIN,
                &prefix,
                after_key.as_deref(),
                usize::from(input.limit),
            )
            .map_err(RuntimeError::before_effect)?;
        activities = rows
            .into_iter()
            .filter_map(|(_, record)| {
                serde_json::from_value::<AgentActivityRecord>(record.value).ok()
            })
            .collect();
    }
    activities.sort_by_key(|a| a.sequence);
    let truncated = activities.len() == usize::from(input.limit);
    let next_after = if truncated {
        activities.last().map(|a| a.sequence)
    } else {
        None
    };
    let page = AgentActivityPage {
        activities,
        next_after,
        truncated,
        outcome: MethodOutcome::Available,
        reason: if source == "error" {
            Some("Cozo mirror unavailable; served from authoritative core records".into())
        } else {
            None
        },
    };
    Ok(outcome(
        ctx,
        serde_json::to_value(page).map_err(|e| RuntimeError::before_effect(e.into()))?,
    ))
}

fn activity_get(
    ctx: &BackendContext<'_>,
    controller: &AgentController<'_>,
    input: &AgentActivityIdInput,
) -> Result<BackendOutcome, RuntimeError> {
    let scope = AgentController::activity_scope(ctx.caller);
    let store = ctx.runtime.chat().episode_store();
    let mut activity = match store.get_agent_activity(&scope, &input.agent_id, input.sequence) {
        Ok(Some(row)) => Some(AgentController::activity_from_row(row)),
        Ok(None) => None,
        Err(error) => {
            tracing::warn!(agent_id = %input.agent_id, %error, "Cozo agent activity lookup failed; using core");
            None
        }
    };
    if activity.is_none() {
        let private = ctx.caller.private_scope();
        activity = controller
            .core()
            .orchestration_get(
                &private,
                AGENT_DOMAIN,
                &agent_activity_key(&input.agent_id, input.sequence),
            )
            .map_err(RuntimeError::before_effect)?
            .and_then(|record| serde_json::from_value(record.value).ok());
    }
    let output = match activity {
        Some(activity) => AgentActivityOutput {
            outcome: MethodOutcome::Available,
            activity: Some(activity),
            reason: None,
        },
        None => AgentActivityOutput {
            outcome: MethodOutcome::NotFound,
            activity: None,
            reason: Some("agent activity record not found".into()),
        },
    };
    Ok(outcome(
        ctx,
        serde_json::to_value(output).map_err(|e| RuntimeError::before_effect(e.into()))?,
    ))
}

#[cfg(test)]
mod source_graph_tests {
    use super::*;

    #[test]
    fn every_crate_can_have_a_specialist_and_a_path_finds_it() {
        let found = source_components();
        assert!(found.iter().filter(|c| c.kind == "crate").count() > 30);
        for component in found.iter().filter(|c| c.kind == "crate") {
            assert!(component.source_readable, "{} has no digest", component.component_id);
        }
        let bridge = resource_component("/srv/git/3tchedDbus/crates/op-grpc-bridge/src/runtime.rs");
        assert_eq!(bridge.as_deref(), Some("crate:op-grpc-bridge"));
        assert_eq!(resource_component("docs/README.md"), None);
        assert!(source_neighbours("crate:op-grpc-bridge").contains(&"crate:op-agents".to_owned()));
    }
}
