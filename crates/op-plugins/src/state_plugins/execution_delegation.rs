//! Schema-owned authority for delegating an admitted requestor operation to
//! one exact committed executor identity/container. Runtime persistence and
//! identity resolution live in the bridge; this plugin is the sole contract.

use super::plugin_scaffold_helpers::method_decl_from_schemars_with_output;
use anyhow::Result;
use async_trait::async_trait;
use op_agents::recipes::{ExecutorDelegationRole, OperationBinding, RunBudget};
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
    pub inference_operation: OperationBinding,
    pub judgment_operation: OperationBinding,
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
