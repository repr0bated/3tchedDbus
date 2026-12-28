//! Schema-owned authority for delegating an admitted requestor operation to
//! one exact committed executor identity/container. Runtime persistence and
//! identity resolution live in the bridge; this plugin is the sole contract.

use super::plugin_scaffold_helpers::method_decl_from_schemars_with_output;
use anyhow::Result;
use async_trait::async_trait;
use op_agents::recipes::{
    ExecutorDelegationRole, JudgmentDelegation, OperationBinding, ProviderDelegation, RunBudget,
};
use op_state::{ApplyResult, Checkpoint, DiffMetadata, PluginCapabilities, StateDiff, StatePlugin};
use op_state_store::{CapabilityDecl, PluginSchema, SideEffect};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use simd_json::OwnedValue as Value;

pub const PLUGIN_NAME: &str = "execution_delegation";
pub const MANAGE_CAPABILITY: &str = "cap.service.execution-delegation.manage@v1";
pub const READ_CAPABILITY: &str = "cap.service.execution-delegation.read@v1";
pub const RESOLVE_CAPABILITY: &str = "cap.service.execution-delegation.resolve@v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum CanonicalExecutorRole {
    Builder,
    Researcher,
    SdkExecutor,
    PythonExecutor,
    RustExecutor,
    JavascriptExecutor,
    GoExecutor,
    ShellExecutor,
}

impl CanonicalExecutorRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Builder => "builder",
            Self::Researcher => "researcher",
            Self::SdkExecutor => "sdk-executor",
            Self::PythonExecutor => "python-executor",
            Self::RustExecutor => "rust-executor",
            Self::JavascriptExecutor => "javascript-executor",
            Self::GoExecutor => "go-executor",
            Self::ShellExecutor => "shell-executor",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "builder" => Some(Self::Builder),
            "researcher" => Some(Self::Researcher),
            "sdk-executor" => Some(Self::SdkExecutor),
            "python-executor" => Some(Self::PythonExecutor),
            "rust-executor" => Some(Self::RustExecutor),
            "javascript-executor" => Some(Self::JavascriptExecutor),
            "go-executor" => Some(Self::GoExecutor),
            "shell-executor" => Some(Self::ShellExecutor),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BindExecutorInput {
    pub role: CanonicalExecutorRole,
    pub expected_revision: u64,
    pub executor_principal_id: String,
    pub executor_session_id: String,
    /// Current committed native container name. Resolution also pins its UUID.
    pub container_id: String,
    pub project_id: String,
    #[schemars(length(min = 1, max = 256))]
    pub resource_prefixes: Vec<String>,
    pub read_only: bool,
    #[schemars(length(min = 1, max = 256))]
    pub operations: Vec<OperationBinding>,
    #[serde(default)]
    pub inference: Option<ProviderDelegation>,
    #[serde(default)]
    pub judgment: Option<JudgmentDelegation>,
    pub expires_unix_ms: i64,
    pub budget: RunBudget,
    pub disclose_result: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RevokeExecutorInput {
    pub role: CanonicalExecutorRole,
    pub expected_revision: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListExecutorsInput {
    pub after_role: Option<CanonicalExecutorRole>,
    #[serde(default = "default_page")]
    #[schemars(range(min = 1, max = 256))]
    pub limit: u16,
}

fn default_page() -> u16 {
    64
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ResolveExecutorInput {
    pub role: CanonicalExecutorRole,
    pub plugin_id: String,
    pub method: String,
    pub project_id: String,
    #[schemars(length(min = 1, max = 256))]
    pub resources: Vec<String>,
    pub read_only: bool,
    pub budget: RunBudget,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DelegationOwnerProof {
    pub operation_id: String,
    pub method: String,
    pub event_id: u64,
    pub event_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ExecutionDelegationBinding {
    pub revision: u64,
    pub active: bool,
    pub requestor_principal_id: String,
    pub requestor_session_id: String,
    pub requestor_session_genesis: String,
    pub executor_principal_id: String,
    pub executor_session_id: String,
    pub executor_session_genesis: String,
    pub container_id: String,
    pub role: ExecutorDelegationRole,
    pub intent_allowlist: Vec<OperationBinding>,
    pub owner: DelegationOwnerProof,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BindExecutorOutput {
    pub binding: ExecutionDelegationBinding,
}

pub type RevokeExecutorOutput = BindExecutorOutput;

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListExecutorsOutput {
    pub bindings: Vec<ExecutionDelegationBinding>,
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ResolveExecutorOutput {
    pub binding: ExecutionDelegationBinding,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.service.execution-delegation.schema@v1"))]
pub struct ExecutionDelegationState {
    pub status: String,
    #[schemars(extend("x-opdbus-private" = true))]
    pub binding_count: u64,
    #[schemars(extend("x-opdbus-private" = true))]
    pub active_count: u64,
}

impl Default for ExecutionDelegationState {
    fn default() -> Self {
        Self {
            status: "active".into(),
            binding_count: 0,
            active_count: 0,
        }
    }
}

pub fn execution_delegation_schema() -> PluginSchema {
    let root = serde_json::to_value(schemars::schema_for!(ExecutionDelegationState))
        .expect("execution delegation state schema serializes");
    let mut schema = super::schemars_adapter::plugin_schema_from_json(
        PLUGIN_NAME,
        "1.0.0",
        "Exact requestor-to-executor identity delegation",
        &root,
    );
    schema.methods.insert(
        "bind_executor".into(),
        method_decl_from_schemars_with_output::<BindExecutorInput, BindExecutorOutput>(
            "bind_executor",
            SideEffect::Mutation,
            false,
            MANAGE_CAPABILITY,
            "mut.service.execution-delegation.bind@v1",
        ),
    );
    schema.methods.insert(
        "revoke_executor".into(),
        method_decl_from_schemars_with_output::<RevokeExecutorInput, RevokeExecutorOutput>(
            "revoke_executor",
            SideEffect::Mutation,
            false,
            MANAGE_CAPABILITY,
            "mut.service.execution-delegation.revoke@v1",
        ),
    );
    schema.methods.insert(
        "list_executors".into(),
        method_decl_from_schemars_with_output::<ListExecutorsInput, ListExecutorsOutput>(
            "list_executors",
            SideEffect::Read,
            true,
            READ_CAPABILITY,
            "obs.service.execution-delegation.list@v1",
        ),
    );
    schema.methods.insert(
        "resolve_executor".into(),
        method_decl_from_schemars_with_output::<ResolveExecutorInput, ResolveExecutorOutput>(
            "resolve_executor",
            SideEffect::Read,
            true,
            RESOLVE_CAPABILITY,
            "obs.service.execution-delegation.resolve@v1",
        ),
    );
    for (id, description) in [
        (MANAGE_CAPABILITY, "Bind or revoke an exact executor identity"),
        (READ_CAPABILITY, "List the caller session's executor bindings"),
        (RESOLVE_CAPABILITY, "Resolve an allowed intent to its exact executor"),
    ] {
        schema.capabilities.insert(
            id.into(),
            CapabilityDecl {
                id: id.into(),
                description: description.into(),
            },
        );
    }
    schema
}

pub struct ExecutionDelegationPlugin;

#[async_trait]
impl StatePlugin for ExecutionDelegationPlugin {
    fn name(&self) -> &str { PLUGIN_NAME }
    fn version(&self) -> &str { "1.0.0" }
    fn schema(&self) -> Option<PluginSchema> { Some(execution_delegation_schema()) }
    async fn calculate_diff(&self, _current: &Value, _desired: &Value) -> Result<StateDiff> {
        Ok(StateDiff { plugin: PLUGIN_NAME.into(), actions: Vec::new(), metadata: DiffMetadata {
            timestamp: chrono::Utc::now().timestamp(), current_hash: String::new(), desired_hash: String::new(),
        }})
    }
    async fn apply_state(&self, _diff: &StateDiff) -> Result<ApplyResult> {
        Ok(ApplyResult { success: true, changes_applied: Vec::new(), errors: Vec::new(), checkpoint: None })
    }
    async fn verify_state(&self, _desired: &Value) -> Result<bool> { Ok(true) }
    async fn create_checkpoint(&self) -> Result<Checkpoint> {
        Ok(Checkpoint { id: uuid::Uuid::new_v4().to_string(), plugin: PLUGIN_NAME.into(),
            timestamp: chrono::Utc::now().timestamp(),
            state_snapshot: simd_json::serde::to_owned_value(ExecutionDelegationState::default())?,
            backend_checkpoint: None })
    }
    async fn rollback(&self, _checkpoint: &Checkpoint) -> Result<()> { Ok(()) }
    fn capabilities(&self) -> PluginCapabilities {
        PluginCapabilities { supports_rollback: false, supports_checkpoints: true,
            supports_verification: true, atomic_operations: false }
    }
}

inventory::submit! {
    crate::default_registry::PluginReg::new(PLUGIN_NAME, |_ctx| {
        std::sync::Arc::new(ExecutionDelegationPlugin)
    })
}

// Source-owned Jev field context. Candidate classifications require review.
inventory::submit! {
    op_blob::field_context::PluginFieldContexts {
        plugin_id: "execution_delegation",
        contract_sha256: "abdaf288a7d03318df81847bd1e84cd18773ad979f205d0d7094e1f9708dd63b",
        annotations_json: r####"{"version":2,"runs":[{"model":"jev-1.16.0","questions_sha256":"ccbfe5b0f3852cf895b03e49d8f616019e7b471535a6ecde2ba77def254c27a3","date":"2026-12-28"}],"categories":["enumerations_sets_choice","identifiers_references","observability_audit_governance","financial_commerce","quantities","ai_search_analytics","coding_vcs_software_architecture","workflow_distributed_systems_orchestration","temporal_date_time","devops_cloud_sre","security_secrets_cryptography","text_markup_structured_content"],"types":["enum","agent_ref","actor_ref","version","count","uri","model_ref","method_ref","plugin_ref","capability_ref","digest","timestamp","limit","container_ref","session_ref","record_ref","resource_path","chain_link"],"restricted_reasons":["personal","secret"],"labels":[
{"run":0,"secret":["no",350,"contents"],"personal":["yes",190,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:bind_executor#/methods/bind_executor/args"]},
{"run":0,"category":0,"type":[0,920],"secret":["no",20,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:bind_executor#/methods/bind_executor/args/$defs/CanonicalExecutorRole","method_input:list_executors#/methods/list_executors/args/$defs/CanonicalExecutorRole","method_input:resolve_executor#/methods/resolve_executor/args/$defs/CanonicalExecutorRole","method_input:revoke_executor#/methods/revoke_executor/args/$defs/CanonicalExecutorRole"]},
{"run":0,"secret":["no",30,"contents"],"personal":["yes",10,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:bind_executor#/methods/bind_executor/args/$defs/JudgmentDelegation","method_result:bind_executor#/methods/bind_executor/returns/$defs/JudgmentDelegation","method_result:list_executors#/methods/list_executors/returns/$defs/JudgmentDelegation","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/JudgmentDelegation","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/JudgmentDelegation"]},
{"run":0,"secret":["no",130,"schema"],"personal":["no",110,"schema"],"restricted":"no","targets":["method_input:bind_executor#/methods/bind_executor/args/$defs/JudgmentDelegation/additionalProperties","method_result:bind_executor#/methods/bind_executor/returns/$defs/JudgmentDelegation/additionalProperties","method_result:list_executors#/methods/list_executors/returns/$defs/JudgmentDelegation/additionalProperties","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/JudgmentDelegation/additionalProperties","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/JudgmentDelegation/additionalProperties"]},
{"run":0,"category":1,"type":[1,950],"secret":["no",10,"model"],"personal":["no",90,"model"],"restricted":"no","targets":["method_input:bind_executor#/methods/bind_executor/args/$defs/JudgmentDelegation/properties/agent_alias","method_result:bind_executor#/methods/bind_executor/returns/$defs/JudgmentDelegation/properties/agent_alias","method_result:list_executors#/methods/list_executors/returns/$defs/JudgmentDelegation/properties/agent_alias","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/JudgmentDelegation/properties/agent_alias","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/JudgmentDelegation/properties/agent_alias"]},
{"run":0,"category":2,"type":[2,720],"secret":["no",20,"panel"],"personal":["yes",870,"panel"],"restricted":"yes","reasons":[0],"targets":["method_input:bind_executor#/methods/bind_executor/args/$defs/JudgmentDelegation/properties/approved_by","method_result:bind_executor#/methods/bind_executor/returns/$defs/JudgmentDelegation/properties/approved_by","method_result:list_executors#/methods/list_executors/returns/$defs/JudgmentDelegation/properties/approved_by","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/JudgmentDelegation/properties/approved_by","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/JudgmentDelegation/properties/approved_by"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:bind_executor#/methods/bind_executor/args/$defs/JudgmentDelegation/properties/operation","method_result:bind_executor#/methods/bind_executor/returns/$defs/JudgmentDelegation/properties/operation","method_result:list_executors#/methods/list_executors/returns/$defs/JudgmentDelegation/properties/operation","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/JudgmentDelegation/properties/operation","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/JudgmentDelegation/properties/operation"]},
{"run":0,"secret":["no",50,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_input:bind_executor#/methods/bind_executor/args/$defs/JudgmentDelegation/properties/profile","method_result:bind_executor#/methods/bind_executor/returns/$defs/JudgmentDelegation/properties/profile","method_result:list_executors#/methods/list_executors/returns/$defs/JudgmentDelegation/properties/profile","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/JudgmentDelegation/properties/profile","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/JudgmentDelegation/properties/profile"]},
{"run":0,"category":1,"type":[3,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:bind_executor#/methods/bind_executor/args/$defs/JudgmentDelegation/properties/question_policy_version","method_result:bind_executor#/methods/bind_executor/returns/$defs/JudgmentDelegation/properties/question_policy_version","method_result:list_executors#/methods/list_executors/returns/$defs/JudgmentDelegation/properties/question_policy_version","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/JudgmentDelegation/properties/question_policy_version","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/JudgmentDelegation/properties/question_policy_version"]},
{"run":0,"category":3,"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:bind_executor#/methods/bind_executor/args/$defs/JudgmentDelegation/properties/spend_quote_microunits","method_result:bind_executor#/methods/bind_executor/returns/$defs/JudgmentDelegation/properties/spend_quote_microunits","method_result:list_executors#/methods/list_executors/returns/$defs/JudgmentDelegation/properties/spend_quote_microunits","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/JudgmentDelegation/properties/spend_quote_microunits","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/JudgmentDelegation/properties/spend_quote_microunits"]},
{"run":0,"category":4,"type":[4,830],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:bind_executor#/methods/bind_executor/args/$defs/JudgmentDelegation/properties/token_quote","method_result:bind_executor#/methods/bind_executor/returns/$defs/JudgmentDelegation/properties/token_quote","method_result:list_executors#/methods/list_executors/returns/$defs/JudgmentDelegation/properties/token_quote","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/JudgmentDelegation/properties/token_quote","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/JudgmentDelegation/properties/token_quote"]},
{"run":0,"secret":["no",140,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_input:bind_executor#/methods/bind_executor/args/$defs/NativeProviderProfile","method_result:bind_executor#/methods/bind_executor/returns/$defs/NativeProviderProfile","method_result:list_executors#/methods/list_executors/returns/$defs/NativeProviderProfile","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/NativeProviderProfile","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/NativeProviderProfile"]},
{"run":0,"secret":["no",110,"schema"],"personal":["no",50,"schema"],"restricted":"no","targets":["method_input:bind_executor#/methods/bind_executor/args/$defs/NativeProviderProfile/additionalProperties","method_result:bind_executor#/methods/bind_executor/returns/$defs/NativeProviderProfile/additionalProperties","method_result:list_executors#/methods/list_executors/returns/$defs/NativeProviderProfile/additionalProperties","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/NativeProviderProfile/additionalProperties","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/NativeProviderProfile/additionalProperties"]},
{"run":0,"category":1,"type":[5,980],"secret":["no",40,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:bind_executor#/methods/bind_executor/args/$defs/NativeProviderProfile/properties/http_uri","method_result:bind_executor#/methods/bind_executor/returns/$defs/NativeProviderProfile/properties/http_uri","method_result:list_executors#/methods/list_executors/returns/$defs/NativeProviderProfile/properties/http_uri","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/NativeProviderProfile/properties/http_uri","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/NativeProviderProfile/properties/http_uri"]},
{"run":0,"category":5,"type":[6,990],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:bind_executor#/methods/bind_executor/args/$defs/NativeProviderProfile/properties/model","method_result:bind_executor#/methods/bind_executor/returns/$defs/NativeProviderProfile/properties/model","method_result:list_executors#/methods/list_executors/returns/$defs/NativeProviderProfile/properties/model","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/NativeProviderProfile/properties/model","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/NativeProviderProfile/properties/model"]},
{"run":0,"category":1,"secret":["no",30,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:bind_executor#/methods/bind_executor/args/$defs/NativeProviderProfile/properties/provider_reference","method_result:bind_executor#/methods/bind_executor/returns/$defs/NativeProviderProfile/properties/provider_reference","method_result:list_executors#/methods/list_executors/returns/$defs/NativeProviderProfile/properties/provider_reference","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/NativeProviderProfile/properties/provider_reference","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/NativeProviderProfile/properties/provider_reference"]},
{"run":0,"category":0,"type":[0,860],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:bind_executor#/methods/bind_executor/args/$defs/NativeProviderProfile/properties/wire_api","method_result:bind_executor#/methods/bind_executor/returns/$defs/NativeProviderProfile/properties/wire_api","method_result:list_executors#/methods/list_executors/returns/$defs/NativeProviderProfile/properties/wire_api","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/NativeProviderProfile/properties/wire_api","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/NativeProviderProfile/properties/wire_api"]},
{"run":0,"secret":["no",150,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_input:bind_executor#/methods/bind_executor/args/$defs/OperationBinding","method_result:bind_executor#/methods/bind_executor/returns/$defs/OperationBinding","method_result:list_executors#/methods/list_executors/returns/$defs/OperationBinding","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/OperationBinding","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/OperationBinding"]},
{"run":0,"secret":["no",120,"schema"],"personal":["no",60,"schema"],"restricted":"no","targets":["method_input:bind_executor#/methods/bind_executor/args/$defs/OperationBinding/additionalProperties","method_result:bind_executor#/methods/bind_executor/returns/$defs/OperationBinding/additionalProperties","method_result:list_executors#/methods/list_executors/returns/$defs/OperationBinding/additionalProperties","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/OperationBinding/additionalProperties","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/OperationBinding/additionalProperties"]},
{"run":0,"category":6,"type":[7,990],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:bind_executor#/methods/bind_executor/args/$defs/OperationBinding/properties/method","method_result:bind_executor#/methods/bind_executor/returns/$defs/OperationBinding/properties/method","method_result:list_executors#/methods/list_executors/returns/$defs/OperationBinding/properties/method","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/OperationBinding/properties/method","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/OperationBinding/properties/method"]},
{"run":0,"category":1,"type":[8,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:bind_executor#/methods/bind_executor/args/$defs/OperationBinding/properties/plugin_id","method_result:bind_executor#/methods/bind_executor/returns/$defs/OperationBinding/properties/plugin_id","method_result:list_executors#/methods/list_executors/returns/$defs/OperationBinding/properties/plugin_id","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/OperationBinding/properties/plugin_id","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/OperationBinding/properties/plugin_id"]},
{"run":0,"category":7,"type":[9,990],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:bind_executor#/methods/bind_executor/args/$defs/OperationBinding/properties/required_capability","method_result:bind_executor#/methods/bind_executor/returns/$defs/OperationBinding/properties/required_capability","method_result:list_executors#/methods/list_executors/returns/$defs/OperationBinding/properties/required_capability","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/OperationBinding/properties/required_capability","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/OperationBinding/properties/required_capability"]},
{"run":0,"category":1,"type":[10,990],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:bind_executor#/methods/bind_executor/args/$defs/OperationBinding/properties/schema_hash","method_result:bind_executor#/methods/bind_executor/returns/$defs/OperationBinding/properties/schema_hash","method_result:list_executors#/methods/list_executors/returns/$defs/OperationBinding/properties/schema_hash","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/OperationBinding/properties/schema_hash","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/OperationBinding/properties/schema_hash"]},
{"run":0,"secret":["no",70,"contents"],"personal":["yes",50,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:bind_executor#/methods/bind_executor/args/$defs/ProviderDelegation","method_result:bind_executor#/methods/bind_executor/returns/$defs/ProviderDelegation","method_result:list_executors#/methods/list_executors/returns/$defs/ProviderDelegation","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/ProviderDelegation","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/ProviderDelegation"]},
{"run":0,"secret":["no",140,"schema"],"personal":["no",70,"schema"],"restricted":"no","targets":["method_input:bind_executor#/methods/bind_executor/args/$defs/ProviderDelegation/additionalProperties","method_result:bind_executor#/methods/bind_executor/returns/$defs/ProviderDelegation/additionalProperties","method_result:list_executors#/methods/list_executors/returns/$defs/ProviderDelegation/additionalProperties","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/ProviderDelegation/additionalProperties","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/ProviderDelegation/additionalProperties"]},
{"run":0,"category":1,"type":[1,910],"secret":["no",20,"model"],"personal":["no",140,"model"],"restricted":"no","targets":["method_input:bind_executor#/methods/bind_executor/args/$defs/ProviderDelegation/properties/agent_alias","method_result:bind_executor#/methods/bind_executor/returns/$defs/ProviderDelegation/properties/agent_alias","method_result:list_executors#/methods/list_executors/returns/$defs/ProviderDelegation/properties/agent_alias","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/ProviderDelegation/properties/agent_alias","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/ProviderDelegation/properties/agent_alias"]},
{"run":0,"category":2,"type":[2,750],"secret":["no",10,"panel"],"personal":["yes",870,"panel"],"restricted":"yes","reasons":[0],"targets":["method_input:bind_executor#/methods/bind_executor/args/$defs/ProviderDelegation/properties/approved_by","method_result:bind_executor#/methods/bind_executor/returns/$defs/ProviderDelegation/properties/approved_by","method_result:list_executors#/methods/list_executors/returns/$defs/ProviderDelegation/properties/approved_by","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/ProviderDelegation/properties/approved_by","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/ProviderDelegation/properties/approved_by"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:bind_executor#/methods/bind_executor/args/$defs/ProviderDelegation/properties/operation","method_result:bind_executor#/methods/bind_executor/returns/$defs/ProviderDelegation/properties/operation","method_result:list_executors#/methods/list_executors/returns/$defs/ProviderDelegation/properties/operation","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/ProviderDelegation/properties/operation","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/ProviderDelegation/properties/operation"]},
{"run":0,"secret":["no",50,"contents"],"personal":["no",50,"contents"],"restricted":"no","targets":["method_input:bind_executor#/methods/bind_executor/args/$defs/ProviderDelegation/properties/profile","method_result:bind_executor#/methods/bind_executor/returns/$defs/ProviderDelegation/properties/profile","method_result:list_executors#/methods/list_executors/returns/$defs/ProviderDelegation/properties/profile","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/ProviderDelegation/properties/profile","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/ProviderDelegation/properties/profile"]},
{"run":0,"category":3,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:bind_executor#/methods/bind_executor/args/$defs/ProviderDelegation/properties/spend_quote_microunits","method_result:bind_executor#/methods/bind_executor/returns/$defs/ProviderDelegation/properties/spend_quote_microunits","method_result:list_executors#/methods/list_executors/returns/$defs/ProviderDelegation/properties/spend_quote_microunits","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/ProviderDelegation/properties/spend_quote_microunits","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/ProviderDelegation/properties/spend_quote_microunits"]},
{"run":0,"category":4,"type":[4,900],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:bind_executor#/methods/bind_executor/args/$defs/ProviderDelegation/properties/token_quote","method_result:bind_executor#/methods/bind_executor/returns/$defs/ProviderDelegation/properties/token_quote","method_result:list_executors#/methods/list_executors/returns/$defs/ProviderDelegation/properties/token_quote","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/ProviderDelegation/properties/token_quote","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/ProviderDelegation/properties/token_quote"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_input:bind_executor#/methods/bind_executor/args/$defs/RunBudget","method_input:resolve_executor#/methods/resolve_executor/args/$defs/RunBudget","method_result:bind_executor#/methods/bind_executor/returns/$defs/RunBudget","method_result:list_executors#/methods/list_executors/returns/$defs/RunBudget","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/RunBudget","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/RunBudget"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_input:bind_executor#/methods/bind_executor/args/$defs/RunBudget/additionalProperties","method_input:resolve_executor#/methods/resolve_executor/args/$defs/RunBudget/additionalProperties","method_result:bind_executor#/methods/bind_executor/returns/$defs/RunBudget/additionalProperties","method_result:list_executors#/methods/list_executors/returns/$defs/RunBudget/additionalProperties","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/RunBudget/additionalProperties","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/RunBudget/additionalProperties"]},
{"run":0,"category":8,"type":[11,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:bind_executor#/methods/bind_executor/args/$defs/RunBudget/properties/deadline_unix_ms","method_input:resolve_executor#/methods/resolve_executor/args/$defs/RunBudget/properties/deadline_unix_ms","method_result:bind_executor#/methods/bind_executor/returns/$defs/RunBudget/properties/deadline_unix_ms","method_result:list_executors#/methods/list_executors/returns/$defs/RunBudget/properties/deadline_unix_ms","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/RunBudget/properties/deadline_unix_ms","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/RunBudget/properties/deadline_unix_ms"]},
{"run":0,"category":4,"type":[12,980],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:bind_executor#/methods/bind_executor/args/$defs/RunBudget/properties/max_context_bytes","method_input:resolve_executor#/methods/resolve_executor/args/$defs/RunBudget/properties/max_context_bytes","method_result:bind_executor#/methods/bind_executor/returns/$defs/RunBudget/properties/max_context_bytes","method_result:list_executors#/methods/list_executors/returns/$defs/RunBudget/properties/max_context_bytes","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/RunBudget/properties/max_context_bytes","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/RunBudget/properties/max_context_bytes"]},
{"run":0,"category":4,"type":[12,850],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:bind_executor#/methods/bind_executor/args/$defs/RunBudget/properties/max_cost_microunits","method_input:resolve_executor#/methods/resolve_executor/args/$defs/RunBudget/properties/max_cost_microunits","method_result:bind_executor#/methods/bind_executor/returns/$defs/RunBudget/properties/max_cost_microunits","method_result:list_executors#/methods/list_executors/returns/$defs/RunBudget/properties/max_cost_microunits","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/RunBudget/properties/max_cost_microunits","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/RunBudget/properties/max_cost_microunits"]},
{"run":0,"category":4,"type":[12,880],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:bind_executor#/methods/bind_executor/args/$defs/RunBudget/properties/max_output_tokens","method_input:resolve_executor#/methods/resolve_executor/args/$defs/RunBudget/properties/max_output_tokens","method_result:bind_executor#/methods/bind_executor/returns/$defs/RunBudget/properties/max_output_tokens","method_result:list_executors#/methods/list_executors/returns/$defs/RunBudget/properties/max_output_tokens","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/RunBudget/properties/max_output_tokens","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/RunBudget/properties/max_output_tokens"]},
{"run":0,"category":4,"type":[12,850],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:bind_executor#/methods/bind_executor/args/$defs/RunBudget/properties/max_tool_calls","method_input:resolve_executor#/methods/resolve_executor/args/$defs/RunBudget/properties/max_tool_calls","method_result:bind_executor#/methods/bind_executor/returns/$defs/RunBudget/properties/max_tool_calls","method_result:list_executors#/methods/list_executors/returns/$defs/RunBudget/properties/max_tool_calls","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/RunBudget/properties/max_tool_calls","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/RunBudget/properties/max_tool_calls"]},
{"run":0,"category":4,"type":[12,810],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:bind_executor#/methods/bind_executor/args/$defs/RunBudget/properties/max_transitions","method_input:resolve_executor#/methods/resolve_executor/args/$defs/RunBudget/properties/max_transitions","method_result:bind_executor#/methods/bind_executor/returns/$defs/RunBudget/properties/max_transitions","method_result:list_executors#/methods/list_executors/returns/$defs/RunBudget/properties/max_transitions","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/RunBudget/properties/max_transitions","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/RunBudget/properties/max_transitions"]},
{"run":0,"category":4,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:bind_executor#/methods/bind_executor/args/$defs/RunBudget/properties/reserved_output_bytes","method_input:resolve_executor#/methods/resolve_executor/args/$defs/RunBudget/properties/reserved_output_bytes","method_result:bind_executor#/methods/bind_executor/returns/$defs/RunBudget/properties/reserved_output_bytes","method_result:list_executors#/methods/list_executors/returns/$defs/RunBudget/properties/reserved_output_bytes","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/RunBudget/properties/reserved_output_bytes","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/RunBudget/properties/reserved_output_bytes"]},
{"run":0,"category":4,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:bind_executor#/methods/bind_executor/args/$defs/RunBudget/properties/reserved_tool_bytes","method_input:resolve_executor#/methods/resolve_executor/args/$defs/RunBudget/properties/reserved_tool_bytes","method_result:bind_executor#/methods/bind_executor/returns/$defs/RunBudget/properties/reserved_tool_bytes","method_result:list_executors#/methods/list_executors/returns/$defs/RunBudget/properties/reserved_tool_bytes","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/RunBudget/properties/reserved_tool_bytes","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/RunBudget/properties/reserved_tool_bytes"]},
{"run":0,"secret":["no",60,"schema"],"personal":["no",70,"schema"],"restricted":"no","targets":["method_input:bind_executor#/methods/bind_executor/args/additionalProperties"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:bind_executor#/methods/bind_executor/args/properties/budget"]},
{"run":0,"category":1,"type":[13,1000],"secret":["no",30,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:bind_executor#/methods/bind_executor/args/properties/container_id"]},
{"run":0,"category":9,"secret":["no",10,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:bind_executor#/methods/bind_executor/args/properties/disclose_result"]},
{"run":0,"category":2,"secret":["no",20,"panel"],"personal":["yes",300,"owner"],"restricted":"yes","reasons":[0],"targets":["method_input:bind_executor#/methods/bind_executor/args/properties/executor_principal_id"]},
{"run":0,"category":1,"type":[14,890],"secret":["no",310,"panel"],"personal":["yes",60,"owner"],"restricted":"yes","reasons":[0],"targets":["method_input:bind_executor#/methods/bind_executor/args/properties/executor_session_id"]},
{"run":0,"category":1,"type":[3,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:bind_executor#/methods/bind_executor/args/properties/expected_revision"]},
{"run":0,"category":8,"type":[11,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:bind_executor#/methods/bind_executor/args/properties/expires_unix_ms"]},
{"run":0,"secret":["no",100,"contents"],"personal":["yes",80,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:bind_executor#/methods/bind_executor/args/properties/inference"]},
{"run":0,"secret":["no",270,"contents"],"personal":["yes",90,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:bind_executor#/methods/bind_executor/args/properties/inference/anyOf/0"]},
{"run":0,"category":6,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_input:bind_executor#/methods/bind_executor/args/properties/inference/anyOf/1"]},
{"run":0,"secret":["no",100,"contents"],"personal":["yes",140,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:bind_executor#/methods/bind_executor/args/properties/judgment"]},
{"run":0,"secret":["no",200,"contents"],"personal":["yes",320,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:bind_executor#/methods/bind_executor/args/properties/judgment/anyOf/0"]},
{"run":0,"category":0,"secret":["no",10,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_input:bind_executor#/methods/bind_executor/args/properties/judgment/anyOf/1"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:bind_executor#/methods/bind_executor/args/properties/operations"]},
{"run":0,"secret":["no",120,"contents"],"personal":["no",50,"contents"],"restricted":"no","targets":["method_input:bind_executor#/methods/bind_executor/args/properties/operations/items"]},
{"run":0,"category":1,"type":[15,710],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:bind_executor#/methods/bind_executor/args/properties/project_id"]},
{"run":0,"category":10,"secret":["no",10,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:bind_executor#/methods/bind_executor/args/properties/read_only"]},
{"run":0,"category":1,"type":[16,900],"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:bind_executor#/methods/bind_executor/args/properties/resource_prefixes"]},
{"run":0,"category":1,"type":[16,820],"secret":["no",20,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:bind_executor#/methods/bind_executor/args/properties/resource_prefixes/items"]},
{"run":0,"category":0,"secret":["no",20,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_input:bind_executor#/methods/bind_executor/args/properties/role"]},
{"run":0,"secret":["no",90,"contents"],"personal":["no",100,"contents"],"restricted":"no","targets":["method_input:list_executors#/methods/list_executors/args"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_input:list_executors#/methods/list_executors/args/additionalProperties"]},
{"run":0,"category":10,"secret":["no",10,"contents"],"personal":["no",170,"contents"],"restricted":"no","targets":["method_input:list_executors#/methods/list_executors/args/properties/after_role"]},
{"run":0,"category":0,"type":[0,760],"secret":["no",20,"contents"],"personal":["no",60,"contents"],"restricted":"no","targets":["method_input:list_executors#/methods/list_executors/args/properties/after_role/anyOf/0"]},
{"run":0,"category":10,"secret":["no",10,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_input:list_executors#/methods/list_executors/args/properties/after_role/anyOf/1"]},
{"run":0,"category":4,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:list_executors#/methods/list_executors/args/properties/limit"]},
{"run":0,"secret":["no",200,"contents"],"personal":["no",160,"contents"],"restricted":"no","targets":["method_input:resolve_executor#/methods/resolve_executor/args"]},
{"run":0,"secret":["no",70,"schema"],"personal":["no",50,"schema"],"restricted":"no","targets":["method_input:resolve_executor#/methods/resolve_executor/args/additionalProperties"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:resolve_executor#/methods/resolve_executor/args/properties/budget"]},
{"run":0,"category":6,"type":[7,950],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:resolve_executor#/methods/resolve_executor/args/properties/method"]},
{"run":0,"category":1,"type":[8,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:resolve_executor#/methods/resolve_executor/args/properties/plugin_id"]},
{"run":0,"category":1,"type":[15,760],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:resolve_executor#/methods/resolve_executor/args/properties/project_id"]},
{"run":0,"category":9,"secret":["no",10,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:resolve_executor#/methods/resolve_executor/args/properties/read_only"]},
{"run":0,"secret":["no",50,"contents"],"personal":["no",50,"contents"],"restricted":"no","targets":["method_input:resolve_executor#/methods/resolve_executor/args/properties/resources"]},
{"run":0,"category":1,"type":[16,820],"secret":["no",30,"model"],"personal":["no",50,"model"],"restricted":"no","targets":["method_input:resolve_executor#/methods/resolve_executor/args/properties/resources/items"]},
{"run":0,"category":0,"type":[0,900],"secret":["no",60,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_input:resolve_executor#/methods/resolve_executor/args/properties/role"]},
{"run":0,"secret":["unresolved",110,"contents"],"personal":["unresolved",290,"contents"],"restricted":"unresolved","targets":["method_input:revoke_executor#/methods/revoke_executor/args"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",70,"schema"],"restricted":"no","targets":["method_input:revoke_executor#/methods/revoke_executor/args/additionalProperties"]},
{"run":0,"category":1,"type":[3,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:revoke_executor#/methods/revoke_executor/args/properties/expected_revision"]},
{"run":0,"category":0,"type":[0,850],"secret":["no",10,"contents"],"personal":["no",60,"contents"],"restricted":"no","targets":["method_input:revoke_executor#/methods/revoke_executor/args/properties/role"]},
{"run":0,"secret":["yes",380,"contents"],"personal":["yes",150,"contents"],"restricted":"yes","reasons":[0,1],"targets":["method_result:bind_executor#/methods/bind_executor/returns"]},
{"run":0,"secret":["no",150,"contents"],"personal":["no",520,"contents"],"restricted":"no","targets":["method_result:bind_executor#/methods/bind_executor/returns/$defs/DelegationOwnerProof","method_result:list_executors#/methods/list_executors/returns/$defs/DelegationOwnerProof","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/DelegationOwnerProof","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/DelegationOwnerProof"]},
{"run":0,"secret":["no",60,"schema"],"personal":["no",140,"schema"],"restricted":"no","targets":["method_result:bind_executor#/methods/bind_executor/returns/$defs/DelegationOwnerProof/additionalProperties","method_result:list_executors#/methods/list_executors/returns/$defs/DelegationOwnerProof/additionalProperties","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/DelegationOwnerProof/additionalProperties","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/DelegationOwnerProof/additionalProperties"]},
{"run":0,"category":2,"type":[17,930],"secret":["no",0,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:bind_executor#/methods/bind_executor/returns/$defs/DelegationOwnerProof/properties/event_hash","method_result:list_executors#/methods/list_executors/returns/$defs/DelegationOwnerProof/properties/event_hash","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/DelegationOwnerProof/properties/event_hash","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/DelegationOwnerProof/properties/event_hash"]},
{"run":0,"category":1,"type":[15,770],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:bind_executor#/methods/bind_executor/returns/$defs/DelegationOwnerProof/properties/event_id","method_result:list_executors#/methods/list_executors/returns/$defs/DelegationOwnerProof/properties/event_id","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/DelegationOwnerProof/properties/event_id","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/DelegationOwnerProof/properties/event_id"]},
{"run":0,"category":6,"type":[7,840],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:bind_executor#/methods/bind_executor/returns/$defs/DelegationOwnerProof/properties/method","method_result:list_executors#/methods/list_executors/returns/$defs/DelegationOwnerProof/properties/method","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/DelegationOwnerProof/properties/method","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/DelegationOwnerProof/properties/method"]},
{"run":0,"category":7,"secret":["no",20,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:bind_executor#/methods/bind_executor/returns/$defs/DelegationOwnerProof/properties/operation_id","method_result:list_executors#/methods/list_executors/returns/$defs/DelegationOwnerProof/properties/operation_id","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/DelegationOwnerProof/properties/operation_id","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/DelegationOwnerProof/properties/operation_id"]},
{"run":0,"secret":["yes",170,"contents"],"personal":["yes",160,"contents"],"restricted":"yes","reasons":[0,1],"targets":["method_result:bind_executor#/methods/bind_executor/returns/$defs/ExecutionDelegationBinding","method_result:list_executors#/methods/list_executors/returns/$defs/ExecutionDelegationBinding","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/ExecutionDelegationBinding","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/ExecutionDelegationBinding"]},
{"run":0,"secret":["no",100,"schema"],"personal":["no",70,"schema"],"restricted":"no","targets":["method_result:bind_executor#/methods/bind_executor/returns/$defs/ExecutionDelegationBinding/additionalProperties","method_result:list_executors#/methods/list_executors/returns/$defs/ExecutionDelegationBinding/additionalProperties","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/ExecutionDelegationBinding/additionalProperties","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/ExecutionDelegationBinding/additionalProperties"]},
{"run":0,"category":0,"secret":["no",20,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:bind_executor#/methods/bind_executor/returns/$defs/ExecutionDelegationBinding/properties/active","method_result:list_executors#/methods/list_executors/returns/$defs/ExecutionDelegationBinding/properties/active","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/ExecutionDelegationBinding/properties/active","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/ExecutionDelegationBinding/properties/active"]},
{"run":0,"category":1,"type":[13,1000],"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:bind_executor#/methods/bind_executor/returns/$defs/ExecutionDelegationBinding/properties/container_id","method_result:list_executors#/methods/list_executors/returns/$defs/ExecutionDelegationBinding/properties/container_id","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/ExecutionDelegationBinding/properties/container_id","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/ExecutionDelegationBinding/properties/container_id"]},
{"run":0,"category":1,"secret":["no",20,"panel"],"personal":["yes",530,"owner"],"restricted":"yes","reasons":[0],"targets":["method_result:bind_executor#/methods/bind_executor/returns/$defs/ExecutionDelegationBinding/properties/executor_principal_id","method_result:list_executors#/methods/list_executors/returns/$defs/ExecutionDelegationBinding/properties/executor_principal_id","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/ExecutionDelegationBinding/properties/executor_principal_id","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/ExecutionDelegationBinding/properties/executor_principal_id"]},
{"run":0,"category":1,"type":[14,740],"secret":["yes",40,"owner"],"personal":["no",80,"model"],"restricted":"yes","reasons":[1],"targets":["method_result:bind_executor#/methods/bind_executor/returns/$defs/ExecutionDelegationBinding/properties/executor_session_genesis","method_result:list_executors#/methods/list_executors/returns/$defs/ExecutionDelegationBinding/properties/executor_session_genesis","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/ExecutionDelegationBinding/properties/executor_session_genesis","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/ExecutionDelegationBinding/properties/executor_session_genesis"]},
{"run":0,"category":1,"type":[14,970],"secret":["no",140,"panel"],"personal":["yes",70,"owner"],"restricted":"yes","reasons":[0],"targets":["method_result:bind_executor#/methods/bind_executor/returns/$defs/ExecutionDelegationBinding/properties/executor_session_id","method_result:list_executors#/methods/list_executors/returns/$defs/ExecutionDelegationBinding/properties/executor_session_id","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/ExecutionDelegationBinding/properties/executor_session_id","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/ExecutionDelegationBinding/properties/executor_session_id"]},
{"run":0,"category":7,"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:bind_executor#/methods/bind_executor/returns/$defs/ExecutionDelegationBinding/properties/intent_allowlist","method_result:list_executors#/methods/list_executors/returns/$defs/ExecutionDelegationBinding/properties/intent_allowlist","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/ExecutionDelegationBinding/properties/intent_allowlist","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/ExecutionDelegationBinding/properties/intent_allowlist"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:bind_executor#/methods/bind_executor/returns/$defs/ExecutionDelegationBinding/properties/intent_allowlist/items","method_result:list_executors#/methods/list_executors/returns/$defs/ExecutionDelegationBinding/properties/intent_allowlist/items","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/ExecutionDelegationBinding/properties/intent_allowlist/items","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/ExecutionDelegationBinding/properties/intent_allowlist/items"]},
{"run":0,"secret":["unresolved",70,"contents"],"personal":["unresolved",550,"contents"],"restricted":"unresolved","targets":["method_result:bind_executor#/methods/bind_executor/returns/$defs/ExecutionDelegationBinding/properties/owner","method_result:list_executors#/methods/list_executors/returns/$defs/ExecutionDelegationBinding/properties/owner","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/ExecutionDelegationBinding/properties/owner","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/ExecutionDelegationBinding/properties/owner"]},
{"run":0,"category":2,"secret":["no",10,"panel"],"personal":["yes",450,"owner"],"restricted":"yes","reasons":[0],"targets":["method_result:bind_executor#/methods/bind_executor/returns/$defs/ExecutionDelegationBinding/properties/requestor_principal_id","method_result:list_executors#/methods/list_executors/returns/$defs/ExecutionDelegationBinding/properties/requestor_principal_id","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/ExecutionDelegationBinding/properties/requestor_principal_id","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/ExecutionDelegationBinding/properties/requestor_principal_id"]},
{"run":0,"category":1,"type":[14,730],"secret":["yes",60,"owner"],"personal":["no",120,"model"],"restricted":"yes","reasons":[1],"targets":["method_result:bind_executor#/methods/bind_executor/returns/$defs/ExecutionDelegationBinding/properties/requestor_session_genesis","method_result:list_executors#/methods/list_executors/returns/$defs/ExecutionDelegationBinding/properties/requestor_session_genesis","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/ExecutionDelegationBinding/properties/requestor_session_genesis","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/ExecutionDelegationBinding/properties/requestor_session_genesis"]},
{"run":0,"category":1,"type":[14,1000],"secret":["no",100,"panel"],"personal":["yes",140,"owner"],"restricted":"yes","reasons":[0],"targets":["method_result:bind_executor#/methods/bind_executor/returns/$defs/ExecutionDelegationBinding/properties/requestor_session_id","method_result:list_executors#/methods/list_executors/returns/$defs/ExecutionDelegationBinding/properties/requestor_session_id","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/ExecutionDelegationBinding/properties/requestor_session_id","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/ExecutionDelegationBinding/properties/requestor_session_id"]},
{"run":0,"category":1,"type":[3,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:bind_executor#/methods/bind_executor/returns/$defs/ExecutionDelegationBinding/properties/revision","method_result:list_executors#/methods/list_executors/returns/$defs/ExecutionDelegationBinding/properties/revision","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/ExecutionDelegationBinding/properties/revision","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/ExecutionDelegationBinding/properties/revision"]},
{"run":0,"category":0,"type":[0,780],"secret":["no",20,"contents"],"personal":["yes",30,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:bind_executor#/methods/bind_executor/returns/$defs/ExecutionDelegationBinding/properties/role","method_result:list_executors#/methods/list_executors/returns/$defs/ExecutionDelegationBinding/properties/role","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/ExecutionDelegationBinding/properties/role","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/ExecutionDelegationBinding/properties/role"]},
{"run":0,"secret":["no",60,"contents"],"personal":["yes",140,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:bind_executor#/methods/bind_executor/returns/$defs/ExecutorDelegationRole","method_result:list_executors#/methods/list_executors/returns/$defs/ExecutorDelegationRole","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/ExecutorDelegationRole","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/ExecutorDelegationRole"]},
{"run":0,"secret":["no",90,"schema"],"personal":["no",90,"schema"],"restricted":"no","targets":["method_result:bind_executor#/methods/bind_executor/returns/$defs/ExecutorDelegationRole/additionalProperties","method_result:list_executors#/methods/list_executors/returns/$defs/ExecutorDelegationRole/additionalProperties","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/ExecutorDelegationRole/additionalProperties","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/ExecutorDelegationRole/additionalProperties"]},
{"run":0,"category":2,"type":[2,960],"secret":["no",10,"panel"],"personal":["yes",910,"panel"],"restricted":"yes","reasons":[0],"targets":["method_result:bind_executor#/methods/bind_executor/returns/$defs/ExecutorDelegationRole/properties/approved_by","method_result:list_executors#/methods/list_executors/returns/$defs/ExecutorDelegationRole/properties/approved_by","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/ExecutorDelegationRole/properties/approved_by","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/ExecutorDelegationRole/properties/approved_by"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:bind_executor#/methods/bind_executor/returns/$defs/ExecutorDelegationRole/properties/budget","method_result:list_executors#/methods/list_executors/returns/$defs/ExecutorDelegationRole/properties/budget","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/ExecutorDelegationRole/properties/budget","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/ExecutorDelegationRole/properties/budget"]},
{"run":0,"category":1,"type":[13,1000],"secret":["no",30,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:bind_executor#/methods/bind_executor/returns/$defs/ExecutorDelegationRole/properties/container_id","method_result:list_executors#/methods/list_executors/returns/$defs/ExecutorDelegationRole/properties/container_id","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/ExecutorDelegationRole/properties/container_id","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/ExecutorDelegationRole/properties/container_id"]},
{"run":0,"category":9,"secret":["no",20,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:bind_executor#/methods/bind_executor/returns/$defs/ExecutorDelegationRole/properties/disclose_result","method_result:list_executors#/methods/list_executors/returns/$defs/ExecutorDelegationRole/properties/disclose_result","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/ExecutorDelegationRole/properties/disclose_result","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/ExecutorDelegationRole/properties/disclose_result"]},
{"run":0,"category":9,"secret":["no",30,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:bind_executor#/methods/bind_executor/returns/$defs/ExecutorDelegationRole/properties/enabled","method_result:list_executors#/methods/list_executors/returns/$defs/ExecutorDelegationRole/properties/enabled","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/ExecutorDelegationRole/properties/enabled","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/ExecutorDelegationRole/properties/enabled"]},
{"run":0,"category":1,"secret":["no",20,"panel"],"personal":["yes",300,"owner"],"restricted":"yes","reasons":[0],"targets":["method_result:bind_executor#/methods/bind_executor/returns/$defs/ExecutorDelegationRole/properties/executor_principal_id","method_result:list_executors#/methods/list_executors/returns/$defs/ExecutorDelegationRole/properties/executor_principal_id","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/ExecutorDelegationRole/properties/executor_principal_id","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/ExecutorDelegationRole/properties/executor_principal_id"]},
{"run":0,"category":8,"type":[11,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:bind_executor#/methods/bind_executor/returns/$defs/ExecutorDelegationRole/properties/expires_unix_ms","method_result:list_executors#/methods/list_executors/returns/$defs/ExecutorDelegationRole/properties/expires_unix_ms","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/ExecutorDelegationRole/properties/expires_unix_ms","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/ExecutorDelegationRole/properties/expires_unix_ms"]},
{"run":0,"secret":["no",70,"contents"],"personal":["yes",60,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:bind_executor#/methods/bind_executor/returns/$defs/ExecutorDelegationRole/properties/inference","method_result:list_executors#/methods/list_executors/returns/$defs/ExecutorDelegationRole/properties/inference","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/ExecutorDelegationRole/properties/inference","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/ExecutorDelegationRole/properties/inference"]},
{"run":0,"secret":["no",170,"contents"],"personal":["yes",130,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:bind_executor#/methods/bind_executor/returns/$defs/ExecutorDelegationRole/properties/inference/anyOf/0","method_result:list_executors#/methods/list_executors/returns/$defs/ExecutorDelegationRole/properties/inference/anyOf/0","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/ExecutorDelegationRole/properties/inference/anyOf/0","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/ExecutorDelegationRole/properties/inference/anyOf/0"]},
{"run":0,"category":0,"secret":["no",10,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:bind_executor#/methods/bind_executor/returns/$defs/ExecutorDelegationRole/properties/inference/anyOf/1","method_result:list_executors#/methods/list_executors/returns/$defs/ExecutorDelegationRole/properties/inference/anyOf/1","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/ExecutorDelegationRole/properties/inference/anyOf/1","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/ExecutorDelegationRole/properties/inference/anyOf/1"]},
{"run":0,"category":11,"secret":["no",60,"contents"],"personal":["yes",70,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:bind_executor#/methods/bind_executor/returns/$defs/ExecutorDelegationRole/properties/judgment","method_result:list_executors#/methods/list_executors/returns/$defs/ExecutorDelegationRole/properties/judgment","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/ExecutorDelegationRole/properties/judgment","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/ExecutorDelegationRole/properties/judgment"]},
{"run":0,"secret":["no",90,"contents"],"personal":["yes",200,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:bind_executor#/methods/bind_executor/returns/$defs/ExecutorDelegationRole/properties/judgment/anyOf/0","method_result:list_executors#/methods/list_executors/returns/$defs/ExecutorDelegationRole/properties/judgment/anyOf/0","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/ExecutorDelegationRole/properties/judgment/anyOf/0","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/ExecutorDelegationRole/properties/judgment/anyOf/0"]},
{"run":0,"category":0,"secret":["no",10,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:bind_executor#/methods/bind_executor/returns/$defs/ExecutorDelegationRole/properties/judgment/anyOf/1","method_result:list_executors#/methods/list_executors/returns/$defs/ExecutorDelegationRole/properties/judgment/anyOf/1","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/ExecutorDelegationRole/properties/judgment/anyOf/1","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/ExecutorDelegationRole/properties/judgment/anyOf/1"]},
{"run":0,"secret":["no",50,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:bind_executor#/methods/bind_executor/returns/$defs/ExecutorDelegationRole/properties/operations","method_result:list_executors#/methods/list_executors/returns/$defs/ExecutorDelegationRole/properties/operations","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/ExecutorDelegationRole/properties/operations","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/ExecutorDelegationRole/properties/operations"]},
{"run":0,"secret":["no",90,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:bind_executor#/methods/bind_executor/returns/$defs/ExecutorDelegationRole/properties/operations/items","method_result:list_executors#/methods/list_executors/returns/$defs/ExecutorDelegationRole/properties/operations/items","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/ExecutorDelegationRole/properties/operations/items","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/ExecutorDelegationRole/properties/operations/items"]},
{"run":0,"category":1,"type":[15,770],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:bind_executor#/methods/bind_executor/returns/$defs/ExecutorDelegationRole/properties/project_id","method_result:list_executors#/methods/list_executors/returns/$defs/ExecutorDelegationRole/properties/project_id","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/ExecutorDelegationRole/properties/project_id","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/ExecutorDelegationRole/properties/project_id"]},
{"run":0,"category":10,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:bind_executor#/methods/bind_executor/returns/$defs/ExecutorDelegationRole/properties/read_only","method_result:list_executors#/methods/list_executors/returns/$defs/ExecutorDelegationRole/properties/read_only","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/ExecutorDelegationRole/properties/read_only","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/ExecutorDelegationRole/properties/read_only"]},
{"run":0,"category":2,"secret":["no",10,"panel"],"personal":["yes",430,"owner"],"restricted":"yes","reasons":[0],"targets":["method_result:bind_executor#/methods/bind_executor/returns/$defs/ExecutorDelegationRole/properties/requestor_principal_id","method_result:list_executors#/methods/list_executors/returns/$defs/ExecutorDelegationRole/properties/requestor_principal_id","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/ExecutorDelegationRole/properties/requestor_principal_id","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/ExecutorDelegationRole/properties/requestor_principal_id"]},
{"run":0,"category":1,"type":[16,870],"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:bind_executor#/methods/bind_executor/returns/$defs/ExecutorDelegationRole/properties/resource_prefixes","method_result:list_executors#/methods/list_executors/returns/$defs/ExecutorDelegationRole/properties/resource_prefixes","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/ExecutorDelegationRole/properties/resource_prefixes","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/ExecutorDelegationRole/properties/resource_prefixes"]},
{"run":0,"category":1,"type":[16,870],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:bind_executor#/methods/bind_executor/returns/$defs/ExecutorDelegationRole/properties/resource_prefixes/items","method_result:list_executors#/methods/list_executors/returns/$defs/ExecutorDelegationRole/properties/resource_prefixes/items","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/ExecutorDelegationRole/properties/resource_prefixes/items","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/ExecutorDelegationRole/properties/resource_prefixes/items"]},
{"run":0,"category":10,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:bind_executor#/methods/bind_executor/returns/$defs/ExecutorDelegationRole/properties/role_id","method_result:list_executors#/methods/list_executors/returns/$defs/ExecutorDelegationRole/properties/role_id","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/ExecutorDelegationRole/properties/role_id","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/ExecutorDelegationRole/properties/role_id"]},
{"run":0,"category":1,"type":[3,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:bind_executor#/methods/bind_executor/returns/$defs/ExecutorDelegationRole/properties/version","method_result:list_executors#/methods/list_executors/returns/$defs/ExecutorDelegationRole/properties/version","method_result:resolve_executor#/methods/resolve_executor/returns/$defs/ExecutorDelegationRole/properties/version","method_result:revoke_executor#/methods/revoke_executor/returns/$defs/ExecutorDelegationRole/properties/version"]},
{"run":0,"secret":["no",40,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_result:bind_executor#/methods/bind_executor/returns/additionalProperties"]},
{"run":0,"secret":["yes",240,"contents"],"personal":["yes",100,"contents"],"restricted":"yes","reasons":[0,1],"targets":["method_result:bind_executor#/methods/bind_executor/returns/properties/binding"]},
{"run":0,"secret":["yes",130,"contents"],"personal":["yes",100,"contents"],"restricted":"yes","reasons":[0,1],"targets":["method_result:list_executors#/methods/list_executors/returns"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",50,"schema"],"restricted":"no","targets":["method_result:list_executors#/methods/list_executors/returns/additionalProperties"]},
{"run":0,"secret":["yes",60,"contents"],"personal":["yes",130,"contents"],"restricted":"yes","reasons":[0,1],"targets":["method_result:list_executors#/methods/list_executors/returns/properties/bindings"]},
{"run":0,"secret":["yes",80,"contents"],"personal":["yes",120,"contents"],"restricted":"yes","reasons":[0,1],"targets":["method_result:list_executors#/methods/list_executors/returns/properties/bindings/items"]},
{"run":0,"category":0,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:list_executors#/methods/list_executors/returns/properties/truncated"]},
{"run":0,"secret":["yes",310,"contents"],"personal":["yes",140,"contents"],"restricted":"yes","reasons":[0,1],"targets":["method_result:resolve_executor#/methods/resolve_executor/returns"]},
{"run":0,"secret":["no",90,"schema"],"personal":["no",50,"schema"],"restricted":"no","targets":["method_result:resolve_executor#/methods/resolve_executor/returns/additionalProperties"]},
{"run":0,"secret":["yes",220,"contents"],"personal":["yes",160,"contents"],"restricted":"yes","reasons":[0,1],"targets":["method_result:resolve_executor#/methods/resolve_executor/returns/properties/binding"]},
{"run":0,"secret":["yes",120,"contents"],"personal":["yes",140,"contents"],"restricted":"yes","reasons":[0,1],"targets":["method_result:revoke_executor#/methods/revoke_executor/returns"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_result:revoke_executor#/methods/revoke_executor/returns/additionalProperties"]},
{"run":0,"secret":["yes",100,"contents"],"personal":["yes",210,"contents"],"restricted":"yes","reasons":[0,1],"targets":["method_result:revoke_executor#/methods/revoke_executor/returns/properties/binding"]},
{"run":0,"category":4,"type":[4,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/active_count"]},
{"run":0,"category":4,"type":[4,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/binding_count"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/status"]}
]}"####,
    }
}
// End source-owned Jev field context.
