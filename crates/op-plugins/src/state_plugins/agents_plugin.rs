//! Agent orchestration plugin contract.
//!
//! The plugin IS the schema: every agent/workstack method is declared once from
//! the Rust DTOs in `op_agents::orchestration`. State materialization keeps one
//! private `records` root that mirrors the core orchestration append owner.
use super::plugin_scaffold_helpers::method_decl_from_schemars_with_output;
use anyhow::Result;
use async_trait::async_trait;
use op_agents::orchestration::{
    AgentActivityIdInput, AgentActivityListInput, AgentActivityOutput, AgentActivityPage,
    AgentOutput, AgentPage, ComponentInput, CorrectAgentInput, ExecutionRoleOutput,
    ExecutionRolePage, IdInput, PageInput, PendingCheckpointPage, PutRoleInput,
    PutUtilityPolicyInput, ResumeCheckpointInput, RevisionInput, RunSummary, StepGateOutput,
    StepGoalsInput, StepVersionInput, StudyNotesInput, SubmitIntentInput, UtilityPolicyOutput,
    UtilityPolicyPage, WorkstackPage, WorkstackResultOutput, ComponentSyncInput,
    ComponentSyncOutput,
};
use op_state::{ApplyResult, Checkpoint, DiffMetadata, PluginCapabilities, StateDiff, StatePlugin};
use op_state_store::{CapabilityDecl, PluginSchema, SideEffect};
use serde::{Deserialize, Serialize};
use simd_json::OwnedValue as Value;

pub const PLUGIN_NAME: &str = "agents";
pub const READ_CAPABILITY: &str = "cap.software.agents.read@v1";
pub const SUBMIT_CAPABILITY: &str = "cap.software.agents.submit@v1";
pub const OBSERVE_CAPABILITY: &str = "cap.software.agents.observe@v1";
pub const CONTROL_CAPABILITY: &str = "cap.software.agents.control@v1";
pub const COMPONENT_SYNC_CAPABILITY: &str = "cap.software.agents.components.sync@v1";
pub const WORK_CAPABILITY: &str = "cap.software.agents.work@v1";
pub const OWN_CAPABILITY: &str = "cap.software.agents.own@v1";
pub const POLICY_READ_CAPABILITY: &str = "cap.software.agents.policy.read@v1";
pub const POLICY_MANAGE_CAPABILITY: &str = "cap.software.agents.policy.manage@v1";
pub const RESULT_READ_CAPABILITY: &str = "cap.software.agents.result.read@v1";

/// One materialized core orchestration record. Values stay inside this typed
/// private envelope; individual agent/workstack APIs return structured DTOs.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(extend("x-opdbus-exact-json-schema" = true))]
pub struct MaterializedRecord {
    pub revision: u64,
    pub value: serde_json::Value,
    pub owner_operation_id: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MaterializedOrchestrationRecords {
    #[serde(default)]
    pub records: std::collections::BTreeMap<String, MaterializedRecord>,
}

/// Plugin-owned state. `records` is the private materialized core write root
/// for the `agents` orchestration domain; no agent or workstack state is
/// stored in workflow records.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.software.plugin.agents.schema@v1"))]
#[schemars(extend("x-oscal-category" = "software"))]
pub struct AgentsState {
    #[serde(default = "default_status")]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.agents.status@v1"))]
    pub status: String,
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "exp.software.plugin.agents.records@v1"))]
    #[schemars(extend("x-opdbus-private" = true))]
    pub records: MaterializedOrchestrationRecords,
}

fn default_status() -> String {
    "active".to_string()
}

impl Default for AgentsState {
    fn default() -> Self {
        Self {
            status: default_status(),
            records: MaterializedOrchestrationRecords::default(),
        }
    }
}

pub struct AgentsPlugin;

impl Default for AgentsPlugin {
    fn default() -> Self {
        Self
    }
}

impl AgentsPlugin {
    pub fn new() -> Self {
        Self
    }
    pub(crate) fn current_state() -> AgentsState {
        AgentsState::default()
    }
}

#[async_trait]
impl StatePlugin for AgentsPlugin {
    fn name(&self) -> &str {
        PLUGIN_NAME
    }
    fn version(&self) -> &str {
        "1.0.0"
    }
    fn schema(&self) -> Option<PluginSchema> {
        Some(agents_schema().subsidiary(|capability| {
            [
                READ_CAPABILITY,
                SUBMIT_CAPABILITY,
                OBSERVE_CAPABILITY,
                CONTROL_CAPABILITY,
                WORK_CAPABILITY,
                OWN_CAPABILITY,
                POLICY_READ_CAPABILITY,
                POLICY_MANAGE_CAPABILITY,
                RESULT_READ_CAPABILITY,
            ]
            .contains(&capability)
        }))
    }
    async fn calculate_diff(&self, _current: &Value, _desired: &Value) -> Result<StateDiff> {
        Ok(StateDiff {
            plugin: self.name().to_string(),
            actions: vec![],
            metadata: DiffMetadata {
                timestamp: chrono::Utc::now().timestamp(),
                current_hash: String::new(),
                desired_hash: String::new(),
            },
        })
    }
    async fn apply_state(&self, _diff: &StateDiff) -> Result<ApplyResult> {
        Ok(ApplyResult {
            success: true,
            changes_applied: vec![],
            errors: vec![],
            checkpoint: None,
        })
    }
    async fn verify_state(&self, _desired: &Value) -> Result<bool> {
        Ok(true)
    }
    async fn create_checkpoint(&self) -> Result<Checkpoint> {
        Ok(Checkpoint {
            id: uuid::Uuid::new_v4().to_string(),
            plugin: self.name().to_string(),
            timestamp: chrono::Utc::now().timestamp(),
            state_snapshot: simd_json::serde::to_owned_value(Self::current_state())?,
            backend_checkpoint: None,
        })
    }
    async fn rollback(&self, _checkpoint: &Checkpoint) -> Result<()> {
        Ok(())
    }
    fn capabilities(&self) -> PluginCapabilities {
        PluginCapabilities {
            supports_rollback: false,
            supports_checkpoints: true,
            supports_verification: true,
            atomic_operations: false,
        }
    }
}

fn declare<I: schemars::JsonSchema, O: schemars::JsonSchema>(
    schema: &mut PluginSchema,
    method: &str,
    display: &str,
    side_effect: SideEffect,
    idempotent: bool,
    capability: &str,
    subid: &str,
) {
    schema.methods.insert(
        method.to_string(),
        method_decl_from_schemars_with_output::<I, O>(
            display,
            side_effect,
            idempotent,
            capability,
            subid,
        ),
    );
}

fn declare_capability(schema: &mut PluginSchema, id: &str, description: &str) {
    schema.capabilities.insert(
        id.to_string(),
        CapabilityDecl {
            id: id.to_string(),
            description: description.to_string(),
        },
    );
}

/// Derived `agents` schema from the typed DTOs.
pub(crate) fn agents_schema() -> PluginSchema {
    let root = serde_json::to_value(schemars::schema_for!(AgentsState))
        .expect("schemars schema serializes to JSON");
    let mut schema = super::schemars_adapter::plugin_schema_from_json(
        PLUGIN_NAME,
        "1.0.0",
        "Agent records, ownership, messages, steps and workstack requests",
        &root,
    );
    let state = simd_json::serde::to_owned_value(&AgentsState::default())
        .expect("AgentsState default serializes");
    super::schemars_adapter::apply_state_defaults(&mut schema, &state);

    declare::<PageInput, AgentPage>(
        &mut schema,
        "list_agents",
        "list_agents",
        SideEffect::Read,
        true,
        READ_CAPABILITY,
        "obs.software.agents.list@v1",
    );
    declare::<IdInput, AgentOutput>(
        &mut schema,
        "get_agent",
        "get_agent",
        SideEffect::Read,
        true,
        READ_CAPABILITY,
        "obs.software.agents.get@v1",
    );
    declare::<ComponentInput, AgentOutput>(
        &mut schema,
        "find_owner",
        "find_owner",
        SideEffect::Read,
        true,
        READ_CAPABILITY,
        "obs.software.agents.owner@v1",
    );
    declare::<SubmitIntentInput, RunSummary>(
        &mut schema,
        "submit_request",
        "submit_request",
        SideEffect::Mutation,
        false,
        SUBMIT_CAPABILITY,
        "mut.software.agents.submit@v1",
    );
    declare::<IdInput, RunSummary>(
        &mut schema,
        "get_workstack",
        "get_workstack",
        SideEffect::Read,
        true,
        OBSERVE_CAPABILITY,
        "obs.software.agents.workstack.get@v1",
    );
    declare::<PageInput, WorkstackPage>(
        &mut schema,
        "list_workstacks",
        "list_workstacks",
        SideEffect::Read,
        true,
        OBSERVE_CAPABILITY,
        "obs.software.agents.workstack.list@v1",
    );
    declare::<RevisionInput, RunSummary>(
        &mut schema,
        "pause_workstack",
        "pause_workstack",
        SideEffect::Mutation,
        false,
        CONTROL_CAPABILITY,
        "mut.software.agents.workstack.pause@v1",
    );
    declare::<RevisionInput, RunSummary>(
        &mut schema,
        "resume_workstack",
        "resume_workstack",
        SideEffect::Mutation,
        false,
        CONTROL_CAPABILITY,
        "mut.software.agents.workstack.resume@v1",
    );
    declare::<RevisionInput, RunSummary>(
        &mut schema,
        "cancel_workstack",
        "cancel_workstack",
        SideEffect::Mutation,
        false,
        CONTROL_CAPABILITY,
        "mut.software.agents.workstack.cancel@v1",
    );
    declare::<ComponentSyncInput, ComponentSyncOutput>(
        &mut schema,
        "sync_component_owners",
        "sync_component_owners",
        SideEffect::Mutation,
        false,
        COMPONENT_SYNC_CAPABILITY,
        "mut.software.agents.components.sync@v1",
    );
    declare::<StudyNotesInput, AgentOutput>(
        &mut schema,
        "add_notes",
        "add_notes",
        SideEffect::Mutation,
        false,
        WORK_CAPABILITY,
        "mut.software.agents.notes.add@v1",
    );
    declare::<StepVersionInput, StepGateOutput>(
        &mut schema,
        "check_step",
        "check_step",
        SideEffect::Mutation,
        false,
        WORK_CAPABILITY,
        "mut.software.agents.step.check@v1",
    );
    declare::<StepVersionInput, StepGateOutput>(
        &mut schema,
        "submit_step",
        "submit_step",
        SideEffect::Mutation,
        false,
        WORK_CAPABILITY,
        "mut.software.agents.step.submit@v1",
    );
    declare::<StepGoalsInput, AgentOutput>(
        &mut schema,
        "set_step_goals",
        "set_step_goals",
        SideEffect::Mutation,
        false,
        OWN_CAPABILITY,
        "mut.software.agents.step.goals@v1",
    );
    declare::<RevisionInput, AgentOutput>(
        &mut schema,
        "hold_agent",
        "hold_agent",
        SideEffect::Mutation,
        false,
        OWN_CAPABILITY,
        "mut.software.agents.hold@v1",
    );
    declare::<RevisionInput, AgentOutput>(
        &mut schema,
        "release_agent",
        "release_agent",
        SideEffect::Mutation,
        false,
        OWN_CAPABILITY,
        "mut.software.agents.release@v1",
    );
    declare::<RevisionInput, AgentOutput>(
        &mut schema,
        "disable_agent",
        "disable_agent",
        SideEffect::Mutation,
        false,
        OWN_CAPABILITY,
        "mut.software.agents.disable@v1",
    );
    declare::<CorrectAgentInput, AgentOutput>(
        &mut schema,
        "correct_agent",
        "correct_agent",
        SideEffect::Mutation,
        false,
        OWN_CAPABILITY,
        "mut.software.agents.correct@v1",
    );
    declare::<PageInput, ExecutionRolePage>(
        &mut schema,
        "list_execution_roles",
        "list_execution_roles",
        SideEffect::Read,
        true,
        POLICY_READ_CAPABILITY,
        "obs.software.agents.role.list@v1",
    );
    declare::<IdInput, ExecutionRoleOutput>(
        &mut schema,
        "get_execution_role",
        "get_execution_role",
        SideEffect::Read,
        true,
        POLICY_READ_CAPABILITY,
        "obs.software.agents.role.get@v1",
    );
    declare::<PageInput, UtilityPolicyPage>(
        &mut schema,
        "list_utility_policies",
        "list_utility_policies",
        SideEffect::Read,
        true,
        POLICY_READ_CAPABILITY,
        "obs.software.agents.policy.list@v1",
    );
    declare::<IdInput, UtilityPolicyOutput>(
        &mut schema,
        "get_utility_policy",
        "get_utility_policy",
        SideEffect::Read,
        true,
        POLICY_READ_CAPABILITY,
        "obs.software.agents.policy.get@v1",
    );
    declare::<PutRoleInput, ExecutionRoleOutput>(
        &mut schema,
        "put_execution_role",
        "put_execution_role",
        SideEffect::Mutation,
        false,
        POLICY_MANAGE_CAPABILITY,
        "mut.software.agents.role.put@v1",
    );
    declare::<RevisionInput, ExecutionRoleOutput>(
        &mut schema,
        "disable_execution_role",
        "disable_execution_role",
        SideEffect::Mutation,
        false,
        POLICY_MANAGE_CAPABILITY,
        "mut.software.agents.role.disable@v1",
    );
    declare::<PutUtilityPolicyInput, UtilityPolicyOutput>(
        &mut schema,
        "put_utility_policy",
        "put_utility_policy",
        SideEffect::Mutation,
        false,
        POLICY_MANAGE_CAPABILITY,
        "mut.software.agents.policy.put@v1",
    );
    declare::<RevisionInput, UtilityPolicyOutput>(
        &mut schema,
        "disable_utility_policy",
        "disable_utility_policy",
        SideEffect::Mutation,
        false,
        POLICY_MANAGE_CAPABILITY,
        "mut.software.agents.policy.disable@v1",
    );
    declare::<IdInput, WorkstackResultOutput>(
        &mut schema,
        "get_workstack_result",
        "get_workstack_result",
        SideEffect::Read,
        true,
        RESULT_READ_CAPABILITY,
        "obs.software.agents.workstack.result@v1",
    );
    declare::<PageInput, PendingCheckpointPage>(
        &mut schema,
        "list_pending_checkpoints",
        "list_pending_checkpoints",
        SideEffect::Read,
        true,
        OBSERVE_CAPABILITY,
        "obs.software.agents.checkpoint.list@v1",
    );
    declare::<ResumeCheckpointInput, RunSummary>(
        &mut schema,
        "resume_checkpoint",
        "resume_checkpoint",
        SideEffect::Mutation,
        false,
        CONTROL_CAPABILITY,
        "mut.software.agents.checkpoint.resume@v1",
    );

    declare::<AgentActivityListInput, AgentActivityPage>(
        &mut schema,
        "list_agent_activity",
        "list_agent_activity",
        SideEffect::Read,
        true,
        OBSERVE_CAPABILITY,
        "obs.software.agents.activity.list@v1",
    );
    declare::<AgentActivityIdInput, AgentActivityOutput>(
        &mut schema,
        "get_agent_activity",
        "get_agent_activity",
        SideEffect::Read,
        true,
        READ_CAPABILITY,
        "obs.software.agents.activity.get@v1",
    );

    declare_capability(
        &mut schema,
        READ_CAPABILITY,
        "Grants: list_agents, get_agent, find_owner, get_agent_activity.",
    );
    declare_capability(
        &mut schema,
        SUBMIT_CAPABILITY,
        "Grants: submit_request. Independent of executor tool grants.",
    );
    declare_capability(
        &mut schema,
        OBSERVE_CAPABILITY,
        "Grants: get_workstack, list_workstacks, list_pending_checkpoints, list_agent_activity.",
    );
    declare_capability(
        &mut schema,
        CONTROL_CAPABILITY,
        "Grants: pause_workstack, resume_workstack, cancel_workstack, resume_checkpoint (plus exact approver).",
    );
    declare_capability(
        &mut schema,
        COMPONENT_SYNC_CAPABILITY,
        "Grants: sync_component_owners. Reconcile existing component owners after a graph refresh.",
    );
    declare_capability(
        &mut schema,
        WORK_CAPABILITY,
        "Grants: add_notes, check_step, submit_step (builder only).",
    );
    declare_capability(
        &mut schema,
        OWN_CAPABILITY,
        "Grants: set_step_goals, hold_agent, release_agent, disable_agent, correct_agent (owner in person only).",
    );
    declare_capability(
        &mut schema,
        POLICY_READ_CAPABILITY,
        "Grants: list/get execution roles and utility policies.",
    );
    declare_capability(
        &mut schema,
        POLICY_MANAGE_CAPABILITY,
        "Grants: put/disable execution roles and utility policies. Never given to builder or researcher.",
    );
    declare_capability(
        &mut schema,
        RESULT_READ_CAPABILITY,
        "Grants: get_workstack_result. Reader admission does not require provider rights.",
    );
    schema
}

inventory::submit! {
    crate::default_registry::PluginReg::new("agents", |_ctx| std::sync::Arc::new(AgentsPlugin::new()))
}
