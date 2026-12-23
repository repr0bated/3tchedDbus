use super::plugin_scaffold_helpers::method_decl_from_schemars_with_output;
use anyhow::Result;
use async_trait::async_trait;
use op_state::{ApplyResult, Checkpoint, DiffMetadata, PluginCapabilities, StateDiff, StatePlugin};
use op_state_store::{CapabilityDecl, PluginSchema};
use serde::{Deserialize, Serialize};
use simd_json::OwnedValue as Value;

/// Runtime state of the workflow automation plugin.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.software.plugin.workflows.schema@v1"))]
#[schemars(extend("x-oscal-category" = "software"))]
pub struct WorkflowsState {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_5dac9394893c4379dece2853_structured-v3_4","chunk_sha256":"704ceeeddb58cf17c289c8869f3ae44695006a1be9aba52e76b2c29bf7179f3e","source_sha256":"1109884e49675d900950c286b15b57812507d69210238344f0364c4b1b236f91","source_uri":"https://raw.githubusercontent.com/usnistgov/OSCAL/2b6c31a9c9f825d1c021689f4941df0d07458239/src/metaschema/oscal_ssp_metaschema.xml","version_id":"ver_5dac9394893c4379dece2853"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"observed_state","source_fingerprint":"f0396f5fa1d2905a0057cdc87bbd9966b451c5d1b974373e135c80eb06a2e55b","unstructured":"yes"} */ /// Operational status.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.workflows.status@v1"))]
    pub status: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cb08efcef7c491ece42f5a4d5051498b55b3dfeca8844d14fd68096384f9ce6c","unstructured":"yes"} */ /// Declared workflow pipelines.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "exp.software.plugin.workflows.workflows@v1"))]
    pub workflows: serde_json::Value,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"de125ca846cfc88179f3a67236b18dfdcdfde16e9a11a4595c4542781544c288","unstructured":"yes"} */ /// Workflow scheduler configuration.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "sch.software.plugin.workflows.config@v1"))]
    pub config: serde_json::Value,
}

/// Input struct for StartWorkflow method.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct StartWorkflowInput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"2fab1b4842fc0dcb1e257d56b32f0ae2a0c22f9b0f6d9250969b38f4d0ab6b16","unstructured":"yes"} */ /// Workflow ID to start
    pub workflow_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d9800a2cf4da23b8195542ebe721b2442385e2af2c1babd3715e5b88e3ad304c","unstructured":"yes"} */ /// Execution parameters require 1..=32 string steps in params.steps.
    /// Each step is agent.operation or agent.operation|{JSON object arguments};
    /// binding is at most 256 bytes and argument JSON at most 16384 bytes.
    /// The serialized execution parameters must fit 131072 bytes in total.
    #[schemars(extend("x-opdbus-private" = true))]
    #[schemars(with = "Option<WorkflowExecutionParameters>")]
    pub params: Option<serde_json::Value>,
}

/// Schema view of the existing JSON parameters; wire deserialization stays JSON.
/// Byte limits and operation binding validation remain execution-owner checks.
#[derive(schemars::JsonSchema)]
#[allow(dead_code)] // Used only to derive the sealed schema, never instantiated.
struct WorkflowExecutionParameters {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"be67eb26df8c3169cb97bc3a1f51e6308415d03d51c4905da09eaebfa3af1e2f","unstructured":"yes"} */ #[schemars(length(min = 1, max = 32))]
    steps: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct QueryWorkflowsInput {
    pub workflow_id: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c531d1bbf57d0063e43455bc66f3a83d5a9fb83b5cc30183fa9ec052381c0071","unstructured":"yes"} */ /// Retrieve one exact session-owned execution, including interrupted runs.
    pub execution_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct WorkflowSummary {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_2cce6fbde62d2997efd282ad_structured-v3_10","chunk_sha256":"022d39f4dfeaaa0c28d8a1726b401a0f87a0a86ff1812c91af25e69f8181768c","source_sha256":"4f9e277a177adbcca9527612ce450a33dc6096773fa229d413d801d196c61985","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_assessment-results_schema.json","version_id":"ver_2cce6fbde62d2997efd282ad"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"0d7dfff82f0130a63b279b6529ce78dc16692c0ad522819b88fa82c390ceef11","unstructured":"yes"} */ pub id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9837b5fff64f0a4faae76b8099972363722c1431281dfb99a9fdaea70be315dc","unstructured":"yes"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"55ab7d795b417c75680c0612a50213d8bc40338083de1553fe074c1dddfeb0ba","unstructured":"yes"} */ pub steps: Vec<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fbc4160e7fd0b06d110514143335ebf5b314c2f370995fa93bf3a1bf5a9f592d","unstructured":"yes"} */ pub triggers: Vec<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"2a1569530c01d334b71177b273e3aff45c367fa5b3c566e07f901ef9ab987d80","unstructured":"yes"} */ pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct QueryWorkflowsOutput {
    pub workflows: Vec<WorkflowSummary>,
    pub count: usize,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f6c284ae1993461c8628a968eb656fa8a6a0ffb33d00d8b88f7eaa56e14497e8","unstructured":"yes"} */ /// Bounded execution history of the exact verified caller session. Progress
    /// is query-only; no workflow state watch is provided by this contract.
    pub executions: Vec<WorkflowExecutionSummary>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"727c17d385bb26b717028ca244535045b6b49e34e4a012ff4b94d6a1f9c0fe36","unstructured":"no"} */ /// History is bounded; a full page may omit older executions.
    pub executions_truncated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum WorkflowExecutionStatus {
    Queued,
    Running,
    PauseRequested,
    Paused,
    CancelRequested,
    Cancelled,
    Succeeded,
    Failed,
    OutcomeUnknown,
    Interrupted,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct WorkflowExecutionSummary {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"aeb2dea7c1b9ba3a3ab2d05f7c7158a78f5e7b3173ca57b5ab5b71e6d921a1c5","unstructured":"yes"} */ pub execution_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"5fca2ab06da316a5d8238145477bec86de21372e7d17b491e0a8d6a2fe19d8c5","unstructured":"yes"} */ pub workflow_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"0ec0ae8a634ee7f60caf854b8269cf5fae593cd3d9883088dca0c2e0ca9bb7c4","unstructured":"unresolved"} */ pub status: WorkflowExecutionStatus,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"077e88822750b61c517b4ee3c4a491ae058af1b2f5efb170809cff3670bfec4d","unstructured":"no"} */ pub revision: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"8e799f920f40050b10e114ae50ad6b99f2c0f17696c5d8e725861b79513c43ed","unstructured":"yes"} */ pub accepted_at: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"fdccbbd2b375a29eddd300fb7aceef2f2fe53f6b15d3bacdb3763d72bed5666d","unstructured":"no"} */ pub completed_steps: usize,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"8bae32f17c85d2c2cf7a8aa142ee6ba02f489b9c223888078ae62b8f595034cf","unstructured":"no"} */ /// The current backend request may already have caused effects.
    pub in_flight: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bd9de0e9aaa494a5570ce82ebe59491af89b1d50aeacb00ad2b984bacfa8cf6c","unstructured":"yes"} */ pub reason: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f8d7670e12fa43ca6ad3672bf9a1133702a754ab6a99c8a80c0ede7e67ae6b71","unstructured":"no"} */ /// Terminal episode is committed through the existing private SHM owner.
    /// False with no error means publication is pending or was not attempted.
    pub episode_committed: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"e4db456949a9f39dd04729626815a43cff426a54500de53064d866c8cc6e128b","unstructured":"yes"} */ /// Publication failed; execution status still describes backend effects.
    pub episode_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct WorkflowTransitionOutput {
    pub execution_id: String,
    pub workflow_id: String,
    pub status: WorkflowExecutionStatus,
    pub revision: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3fac86e8ea42fb34b26d327d83861fa6a0391352f4c78473ace78d3ea2ac183e","unstructured":"no"} */ /// Pause/cancel takes effect after the dispatched step settles. It never
    /// undoes backend effects; a timeout leaves its outcome unknown.
    pub in_flight: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct StartWorkflowOutput {
    pub accepted: bool,
    pub execution_id: String,
    pub workflow_id: String,
    pub status: WorkflowExecutionStatus,
    pub accepted_at: String,
}

/// Input struct for PauseWorkflow method.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct PauseWorkflowInput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d6b7c248684aa577a3e276ce83d9877448daf91af7dff08e32510a14f548d5b8","unstructured":"yes"} */ /// Workflow ID to pause
    pub workflow_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1da202399a621642275e677d677d49c1c629dc64b6a4f16a662146f5d95de26e","unstructured":"yes"} */ /// Required when this session has multiple active runs of the workflow.
    pub execution_id: Option<String>,
}

/// Input struct for ResumeWorkflow method.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ResumeWorkflowInput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c376042ff0e81be0e3652c3bc3d3c04a634cd07d74be68d354dab7fb6ece125c","unstructured":"yes"} */ /// Workflow ID to resume
    pub workflow_id: String,
    pub execution_id: Option<String>,
}

/// Input struct for CancelWorkflow method.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct CancelWorkflowInput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"32dcca88b0dc456925537c12b6514b1988626d8ecc6a34675098435d92fd2b1e","unstructured":"yes"} */ /// Workflow ID to cancel
    pub workflow_id: String,
    pub execution_id: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"a2e2525a5bc51c1686bb3b0a0649b8aa1802940ea721e27dce2ca5f702d8e174","unstructured":"no"} */ /// Force cancel even if running
    #[serde(default)]
    pub force: bool,
}

impl Default for WorkflowsState {
    fn default() -> Self {
        Self {
            status: "active".to_string(),
            workflows: serde_json::json!([{"id": "deploy", "name": "Deploy Pipeline", "steps": ["build", "test", "deploy"], "triggers": ["push", "manual"], "status": "idle"}, {"id": "backup", "name": "System Backup", "steps": ["snapshot", "archive", "verify"], "triggers": ["cron"], "status": "idle"}, {"id": "embedding-sync", "name": "Embedding Pipeline Sync", "steps": ["ingest", "chunk", "embed", "store"], "triggers": ["webhook"], "status": "idle"}]),
            config: serde_json::json!({"max_concurrent": 2, "step_timeout_secs": 120, "execution_capacity": 64, "max_steps": 32, "retry_count": 0}),
        }
    }
}

pub struct WorkflowsPlugin;
impl Default for WorkflowsPlugin {
    fn default() -> Self {
        Self
    }
}
impl WorkflowsPlugin {
    pub fn new() -> Self {
        Self
    }
    pub(crate) fn current_state() -> WorkflowsState {
        WorkflowsState {
            status: "active".to_string(),
            workflows: serde_json::json!([{"id": "deploy", "name": "Deploy Pipeline", "steps": ["build", "test", "deploy"], "triggers": ["push", "manual"], "status": "idle"}, {"id": "backup", "name": "System Backup", "steps": ["snapshot", "archive", "verify"], "triggers": ["cron"], "status": "idle"}, {"id": "embedding-sync", "name": "Embedding Pipeline Sync", "steps": ["ingest", "chunk", "embed", "store"], "triggers": ["webhook"], "status": "idle"}]),
            config: serde_json::json!({"max_concurrent": 2, "step_timeout_secs": 120, "execution_capacity": 64, "max_steps": 32, "retry_count": 0}),
        }
    }
}
#[async_trait]
impl StatePlugin for WorkflowsPlugin {
    fn name(&self) -> &str {
        "workflows"
    }
    fn version(&self) -> &str {
        "2.0.0"
    }
    fn schema(&self) -> Option<PluginSchema> {
        Some(
            workflows_schema().subsidiary(|capability| {
                matches!(capability, "workflows.read" | "workflows.write")
            }),
        )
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

/// Derived `workflows` schema from the typed [`WorkflowsState`] struct via schemars.
pub(crate) fn workflows_schema() -> PluginSchema {
    let root = serde_json::to_value(schemars::schema_for!(WorkflowsState))
        .expect("schemars schema serializes to JSON");
    let mut schema = super::schemars_adapter::plugin_schema_from_json(
        "workflows",
        "2.0.0",
        "Workflow automation — pipelines, triggers, execution",
        &root,
    );
    let state = simd_json::serde::to_owned_value(&WorkflowsState::default())
        .expect("WorkflowsState default serializes");
    super::schemars_adapter::apply_state_defaults(&mut schema, &state);

    // StartWorkflow method
    schema.methods.insert(
        "start_workflow".to_string(),
        method_decl_from_schemars_with_output::<StartWorkflowInput, StartWorkflowOutput>(
            "StartWorkflow",
            op_state_store::SideEffect::Mutation,
            false,
            "workflows.write",
            "mut.software.plugin.workflows.start@v1",
        ),
    );

    schema.methods.insert(
        "query_workflows".to_string(),
        method_decl_from_schemars_with_output::<QueryWorkflowsInput, QueryWorkflowsOutput>(
            "query_workflows",
            op_state_store::SideEffect::Read,
            true,
            "workflows.read",
            "obs.software.plugin.workflows.query@v1",
        ),
    );

    // PauseWorkflow method
    schema.methods.insert(
        "pause_workflow".to_string(),
        method_decl_from_schemars_with_output::<PauseWorkflowInput, WorkflowTransitionOutput>(
            "PauseWorkflow",
            op_state_store::SideEffect::Mutation,
            false,
            "workflows.write",
            "mut.software.plugin.workflows.pause@v1",
        ),
    );

    // ResumeWorkflow method
    schema.methods.insert(
        "resume_workflow".to_string(),
        method_decl_from_schemars_with_output::<ResumeWorkflowInput, WorkflowTransitionOutput>(
            "ResumeWorkflow",
            op_state_store::SideEffect::Mutation,
            false,
            "workflows.write",
            "mut.software.plugin.workflows.resume@v1",
        ),
    );

    // CancelWorkflow method
    schema.methods.insert(
        "cancel_workflow".to_string(),
        method_decl_from_schemars_with_output::<CancelWorkflowInput, WorkflowTransitionOutput>(
            "CancelWorkflow",
            op_state_store::SideEffect::Mutation,
            false,
            "workflows.write",
            "mut.software.plugin.workflows.cancel@v1",
        ),
    );

    schema.capabilities.insert(
        "workflows.read".to_string(),
        CapabilityDecl {
            id: "workflows.read".to_string(),
            description: "Grants: query_workflows.".to_string(),
        },
    );
    schema.capabilities.insert(
        "workflows.write".to_string(),
        CapabilityDecl {
            id: "workflows.write".to_string(),
            description:
                "Grants: start_workflow, pause_workflow, resume_workflow, cancel_workflow."
                    .to_string(),
        },
    );

    schema
}

/// Historical receipt journal. New executions use the bridge's private Cozo
/// episode owner; old unscoped receipts are never replayed or adopted.
pub const DEFAULT_WORKFLOW_JOURNAL: &str = "/var/lib/op-dbus/workflows/run-queue.jsonl";

pub fn workflow_summaries() -> Vec<WorkflowSummary> {
    WorkflowsPlugin::current_state()
        .workflows
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|workflow| serde_json::from_value(workflow.clone()).ok())
        .collect()
}

/// Descriptor-only helper. Runtime execution requires the bridge owner and
/// verified identity; no context-free helper may issue an accepted receipt.
pub async fn dispatch_workflows_method(
    method: &str,
    args: &serde_json::Value,
) -> Result<serde_json::Value> {
    match method {
        "query_workflows" => {
            let input: QueryWorkflowsInput = serde_json::from_value(args.clone())?;
            let mut workflows = workflow_summaries();
            if let Some(id) = input.workflow_id {
                workflows.retain(|workflow| workflow.id == id);
            }
            let count = workflows.len();
            Ok(serde_json::to_value(QueryWorkflowsOutput {
                workflows,
                count,
                executions: vec![],
                executions_truncated: false,
            })?)
        }
        "start_workflow" => {
            anyhow::bail!("workflow start requires the verified bridge execution owner")
        }
        "pause_workflow" | "resume_workflow" | "cancel_workflow" => {
            anyhow::bail!(
                "workflows.{method} is declared but no local executor owns that transition"
            )
        }
        other => anyhow::bail!("unknown workflows method '{other}'"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state_plugins::common::oscal::validate_subid;
    use serde_json::Value as JVal;

    fn collect_subids(value: &JVal, out: &mut Vec<String>) {
        if let Some(obj) = value.as_object() {
            if let Some(JVal::String(subid)) = obj.get("x-oscal-subid") {
                out.push(subid.clone());
            }
            for v in obj.values() {
                collect_subids(v, out);
            }
        }
        if let Some(arr) = value.as_array() {
            for v in arr {
                collect_subids(v, out);
            }
        }
    }

    #[test]
    fn all_subids_are_valid() {
        let root = serde_json::to_value(schemars::schema_for!(WorkflowsState))
            .expect("schemars schema serializes to JSON");
        let mut subids = Vec::new();
        collect_subids(&root, &mut subids);
        assert!(!subids.is_empty(), "expected at least one subid");
        for subid in subids {
            assert!(validate_subid(&subid).is_ok(), "invalid subid: {subid}");
        }
    }
}

// Self-registration: the plugin registry discovers this via inventory
// (single source of the catalog; no central dispatch list).
inventory::submit! {
    crate::default_registry::PluginReg::new("workflows", |_ctx| std::sync::Arc::new(WorkflowsPlugin::new()))
}

// Source-owned Jev field context. Candidate classifications require review.
inventory::submit! {
    op_blob::field_context::PluginFieldContexts {
        plugin_id: "workflows",
        contract_sha256: "8da29ff2909a847a0ff176b76cb101fce5b409af8bd8b5a64a28a8d4ec45b328",
        annotations_json: r####"{
"group#f0396f5fa1d2905a0057cdc87bbd9966b451c5d1b974373e135c80eb06a2e55b":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_5dac9394893c4379dece2853_structured-v3_4","chunk_sha256":"704ceeeddb58cf17c289c8869f3ae44695006a1be9aba52e76b2c29bf7179f3e","source_sha256":"1109884e49675d900950c286b15b57812507d69210238344f0364c4b1b236f91","source_uri":"https://raw.githubusercontent.com/usnistgov/OSCAL/2b6c31a9c9f825d1c021689f4941df0d07458239/src/metaschema/oscal_ssp_metaschema.xml","version_id":"ver_5dac9394893c4379dece2853"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"observed_state","source_fingerprint":"f0396f5fa1d2905a0057cdc87bbd9966b451c5d1b974373e135c80eb06a2e55b","unstructured":"yes","targets":["state#/fields/status"]},
"group#cb08efcef7c491ece42f5a4d5051498b55b3dfeca8844d14fd68096384f9ce6c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cb08efcef7c491ece42f5a4d5051498b55b3dfeca8844d14fd68096384f9ce6c","unstructured":"yes","targets":["state#/fields/workflows"]},
"group#de125ca846cfc88179f3a67236b18dfdcdfde16e9a11a4595c4542781544c288":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"de125ca846cfc88179f3a67236b18dfdcdfde16e9a11a4595c4542781544c288","unstructured":"yes","targets":["state#/fields/config"]},
"group#2fab1b4842fc0dcb1e257d56b32f0ae2a0c22f9b0f6d9250969b38f4d0ab6b16":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"2fab1b4842fc0dcb1e257d56b32f0ae2a0c22f9b0f6d9250969b38f4d0ab6b16","unstructured":"yes","targets":["method_input:start_workflow#/methods/start_workflow/args/properties/workflow_id"]},
"group#d9800a2cf4da23b8195542ebe721b2442385e2af2c1babd3715e5b88e3ad304c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d9800a2cf4da23b8195542ebe721b2442385e2af2c1babd3715e5b88e3ad304c","unstructured":"yes","targets":["method_input:start_workflow#/methods/start_workflow/args/properties/params"]},
"group#be67eb26df8c3169cb97bc3a1f51e6308415d03d51c4905da09eaebfa3af1e2f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"be67eb26df8c3169cb97bc3a1f51e6308415d03d51c4905da09eaebfa3af1e2f","unstructured":"yes","targets":["method_input:start_workflow#/methods/start_workflow/args/$defs/WorkflowExecutionParameters/properties/steps"]},
"group#c531d1bbf57d0063e43455bc66f3a83d5a9fb83b5cc30183fa9ec052381c0071":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c531d1bbf57d0063e43455bc66f3a83d5a9fb83b5cc30183fa9ec052381c0071","unstructured":"yes","targets":["method_input:query_workflows#/methods/query_workflows/args/properties/execution_id"]},
"group#0d7dfff82f0130a63b279b6529ce78dc16692c0ad522819b88fa82c390ceef11":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_2cce6fbde62d2997efd282ad_structured-v3_10","chunk_sha256":"022d39f4dfeaaa0c28d8a1726b401a0f87a0a86ff1812c91af25e69f8181768c","source_sha256":"4f9e277a177adbcca9527612ce450a33dc6096773fa229d413d801d196c61985","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_assessment-results_schema.json","version_id":"ver_2cce6fbde62d2997efd282ad"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"0d7dfff82f0130a63b279b6529ce78dc16692c0ad522819b88fa82c390ceef11","unstructured":"yes","targets":["method_result:query_workflows#/methods/query_workflows/returns/$defs/WorkflowSummary/properties/id"]},
"group#9837b5fff64f0a4faae76b8099972363722c1431281dfb99a9fdaea70be315dc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9837b5fff64f0a4faae76b8099972363722c1431281dfb99a9fdaea70be315dc","unstructured":"yes","targets":["method_result:query_workflows#/methods/query_workflows/returns/$defs/WorkflowSummary/properties/name"]},
"group#55ab7d795b417c75680c0612a50213d8bc40338083de1553fe074c1dddfeb0ba":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"55ab7d795b417c75680c0612a50213d8bc40338083de1553fe074c1dddfeb0ba","unstructured":"yes","targets":["method_result:query_workflows#/methods/query_workflows/returns/$defs/WorkflowSummary/properties/steps"]},
"group#fbc4160e7fd0b06d110514143335ebf5b314c2f370995fa93bf3a1bf5a9f592d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fbc4160e7fd0b06d110514143335ebf5b314c2f370995fa93bf3a1bf5a9f592d","unstructured":"yes","targets":["method_result:query_workflows#/methods/query_workflows/returns/$defs/WorkflowSummary/properties/triggers"]},
"group#2a1569530c01d334b71177b273e3aff45c367fa5b3c566e07f901ef9ab987d80":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"2a1569530c01d334b71177b273e3aff45c367fa5b3c566e07f901ef9ab987d80","unstructured":"yes","targets":["method_result:query_workflows#/methods/query_workflows/returns/$defs/WorkflowSummary/properties/status"]},
"group#f6c284ae1993461c8628a968eb656fa8a6a0ffb33d00d8b88f7eaa56e14497e8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f6c284ae1993461c8628a968eb656fa8a6a0ffb33d00d8b88f7eaa56e14497e8","unstructured":"yes","targets":["method_result:query_workflows#/methods/query_workflows/returns/properties/executions"]},
"group#727c17d385bb26b717028ca244535045b6b49e34e4a012ff4b94d6a1f9c0fe36":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"727c17d385bb26b717028ca244535045b6b49e34e4a012ff4b94d6a1f9c0fe36","unstructured":"no","targets":["method_result:query_workflows#/methods/query_workflows/returns/properties/executions_truncated"]},
"group#aeb2dea7c1b9ba3a3ab2d05f7c7158a78f5e7b3173ca57b5ab5b71e6d921a1c5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"aeb2dea7c1b9ba3a3ab2d05f7c7158a78f5e7b3173ca57b5ab5b71e6d921a1c5","unstructured":"yes","targets":["method_result:query_workflows#/methods/query_workflows/returns/$defs/WorkflowExecutionSummary/properties/execution_id"]},
"group#5fca2ab06da316a5d8238145477bec86de21372e7d17b491e0a8d6a2fe19d8c5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"5fca2ab06da316a5d8238145477bec86de21372e7d17b491e0a8d6a2fe19d8c5","unstructured":"yes","targets":["method_result:query_workflows#/methods/query_workflows/returns/$defs/WorkflowExecutionSummary/properties/workflow_id"]},
"group#0ec0ae8a634ee7f60caf854b8269cf5fae593cd3d9883088dca0c2e0ca9bb7c4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"0ec0ae8a634ee7f60caf854b8269cf5fae593cd3d9883088dca0c2e0ca9bb7c4","unstructured":"unresolved","targets":["method_result:query_workflows#/methods/query_workflows/returns/$defs/WorkflowExecutionSummary/properties/status"]},
"group#077e88822750b61c517b4ee3c4a491ae058af1b2f5efb170809cff3670bfec4d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"077e88822750b61c517b4ee3c4a491ae058af1b2f5efb170809cff3670bfec4d","unstructured":"no","targets":["method_result:query_workflows#/methods/query_workflows/returns/$defs/WorkflowExecutionSummary/properties/revision"]},
"group#8e799f920f40050b10e114ae50ad6b99f2c0f17696c5d8e725861b79513c43ed":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"8e799f920f40050b10e114ae50ad6b99f2c0f17696c5d8e725861b79513c43ed","unstructured":"yes","targets":["method_result:query_workflows#/methods/query_workflows/returns/$defs/WorkflowExecutionSummary/properties/accepted_at"]},
"group#fdccbbd2b375a29eddd300fb7aceef2f2fe53f6b15d3bacdb3763d72bed5666d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"fdccbbd2b375a29eddd300fb7aceef2f2fe53f6b15d3bacdb3763d72bed5666d","unstructured":"no","targets":["method_result:query_workflows#/methods/query_workflows/returns/$defs/WorkflowExecutionSummary/properties/completed_steps"]},
"group#8bae32f17c85d2c2cf7a8aa142ee6ba02f489b9c223888078ae62b8f595034cf":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"8bae32f17c85d2c2cf7a8aa142ee6ba02f489b9c223888078ae62b8f595034cf","unstructured":"no","targets":["method_result:query_workflows#/methods/query_workflows/returns/$defs/WorkflowExecutionSummary/properties/in_flight"]},
"group#bd9de0e9aaa494a5570ce82ebe59491af89b1d50aeacb00ad2b984bacfa8cf6c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bd9de0e9aaa494a5570ce82ebe59491af89b1d50aeacb00ad2b984bacfa8cf6c","unstructured":"yes","targets":["method_result:query_workflows#/methods/query_workflows/returns/$defs/WorkflowExecutionSummary/properties/reason"]},
"group#f8d7670e12fa43ca6ad3672bf9a1133702a754ab6a99c8a80c0ede7e67ae6b71":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f8d7670e12fa43ca6ad3672bf9a1133702a754ab6a99c8a80c0ede7e67ae6b71","unstructured":"no","targets":["method_result:query_workflows#/methods/query_workflows/returns/$defs/WorkflowExecutionSummary/properties/episode_committed"]},
"group#e4db456949a9f39dd04729626815a43cff426a54500de53064d866c8cc6e128b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"e4db456949a9f39dd04729626815a43cff426a54500de53064d866c8cc6e128b","unstructured":"yes","targets":["method_result:query_workflows#/methods/query_workflows/returns/$defs/WorkflowExecutionSummary/properties/episode_error"]},
"group#3fac86e8ea42fb34b26d327d83861fa6a0391352f4c78473ace78d3ea2ac183e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3fac86e8ea42fb34b26d327d83861fa6a0391352f4c78473ace78d3ea2ac183e","unstructured":"no","targets":["method_result:cancel_workflow#/methods/cancel_workflow/returns/properties/in_flight","method_result:pause_workflow#/methods/pause_workflow/returns/properties/in_flight","method_result:resume_workflow#/methods/resume_workflow/returns/properties/in_flight"]},
"group#d6b7c248684aa577a3e276ce83d9877448daf91af7dff08e32510a14f548d5b8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d6b7c248684aa577a3e276ce83d9877448daf91af7dff08e32510a14f548d5b8","unstructured":"yes","targets":["method_input:pause_workflow#/methods/pause_workflow/args/properties/workflow_id"]},
"group#1da202399a621642275e677d677d49c1c629dc64b6a4f16a662146f5d95de26e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1da202399a621642275e677d677d49c1c629dc64b6a4f16a662146f5d95de26e","unstructured":"yes","targets":["method_input:pause_workflow#/methods/pause_workflow/args/properties/execution_id"]},
"group#c376042ff0e81be0e3652c3bc3d3c04a634cd07d74be68d354dab7fb6ece125c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c376042ff0e81be0e3652c3bc3d3c04a634cd07d74be68d354dab7fb6ece125c","unstructured":"yes","targets":["method_input:resume_workflow#/methods/resume_workflow/args/properties/workflow_id"]},
"group#32dcca88b0dc456925537c12b6514b1988626d8ecc6a34675098435d92fd2b1e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"32dcca88b0dc456925537c12b6514b1988626d8ecc6a34675098435d92fd2b1e","unstructured":"yes","targets":["method_input:cancel_workflow#/methods/cancel_workflow/args/properties/workflow_id"]},
"group#a2e2525a5bc51c1686bb3b0a0649b8aa1802940ea721e27dce2ca5f702d8e174":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"a2e2525a5bc51c1686bb3b0a0649b8aa1802940ea721e27dce2ca5f702d8e174","unstructured":"no","targets":["method_input:cancel_workflow#/methods/cancel_workflow/args/properties/force"]},
"group#edc883c33e85518be9e5b178afd6f549e351bfbdc044e33dc810b6306c17b320":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"edc883c33e85518be9e5b178afd6f549e351bfbdc044e33dc810b6306c17b320","unstructured":"unresolved","targets":["method_input:cancel_workflow#/methods/cancel_workflow/args"]},
"group#660f67701662a4da6b36c045b210bff42ff59fd5389f983303be98bd168adc65":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"660f67701662a4da6b36c045b210bff42ff59fd5389f983303be98bd168adc65","unstructured":"yes","targets":["method_input:cancel_workflow#/methods/cancel_workflow/args/properties/execution_id"]},
"group#0a546cc608a84f729e2c8ae4afff25ecb7be4772b5a26c78a87f6391a9b80ac2":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0a546cc608a84f729e2c8ae4afff25ecb7be4772b5a26c78a87f6391a9b80ac2","unstructured":"yes","targets":["method_result:cancel_workflow#/methods/cancel_workflow/returns"]},
"group#bad12c708503a31013a0604f86225a2a89dea3495d2b0a044c162f0ca3ccee94":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bad12c708503a31013a0604f86225a2a89dea3495d2b0a044c162f0ca3ccee94","unstructured":"unresolved","targets":["method_result:cancel_workflow#/methods/cancel_workflow/returns/$defs/WorkflowExecutionStatus","method_result:pause_workflow#/methods/pause_workflow/returns/$defs/WorkflowExecutionStatus","method_result:query_workflows#/methods/query_workflows/returns/$defs/WorkflowExecutionStatus","method_result:resume_workflow#/methods/resume_workflow/returns/$defs/WorkflowExecutionStatus","method_result:start_workflow#/methods/start_workflow/returns/$defs/WorkflowExecutionStatus"]},
"group#dc38c6fa222d6033f3c4d84326fc6bf6112352635a84e7628ae34f23aca4b53f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dc38c6fa222d6033f3c4d84326fc6bf6112352635a84e7628ae34f23aca4b53f","unstructured":"yes","targets":["method_result:cancel_workflow#/methods/cancel_workflow/returns/properties/execution_id"]},
"group#2d4aad478bc355e2b4321f18d446411e3cc625780cd5db438e054ab94cfba636":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2d4aad478bc355e2b4321f18d446411e3cc625780cd5db438e054ab94cfba636","unstructured":"no","targets":["method_result:cancel_workflow#/methods/cancel_workflow/returns/properties/revision"]},
"group#57456e3634225fb84e59dd2a3f800771bc776cf320898a7392434fb523f81f50":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"57456e3634225fb84e59dd2a3f800771bc776cf320898a7392434fb523f81f50","unstructured":"no","targets":["method_result:cancel_workflow#/methods/cancel_workflow/returns/properties/status"]},
"group#11c5b77194ce87e9f6bb4d9236654462de34e5b0774e2ba65344857f61fd9752":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"11c5b77194ce87e9f6bb4d9236654462de34e5b0774e2ba65344857f61fd9752","unstructured":"yes","targets":["method_result:cancel_workflow#/methods/cancel_workflow/returns/properties/workflow_id"]},
"group#514708fc01ca0391131e62a3e07fbc481962a0b595fcdcd4ec4602ba8cc86643":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"514708fc01ca0391131e62a3e07fbc481962a0b595fcdcd4ec4602ba8cc86643","unstructured":"yes","targets":["method_input:pause_workflow#/methods/pause_workflow/args"]},
"group#fc16fd114d0b789de7145f0331f09976eb8c940c40d5da6e010e1a0b839f10ac":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"fc16fd114d0b789de7145f0331f09976eb8c940c40d5da6e010e1a0b839f10ac","unstructured":"yes","targets":["method_result:pause_workflow#/methods/pause_workflow/returns"]},
"group#f8eb9ee22e0e34b9585f41b3ec6dfe81dc14bd66542c937c49077324f629e429":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"f8eb9ee22e0e34b9585f41b3ec6dfe81dc14bd66542c937c49077324f629e429","unstructured":"yes","targets":["method_result:pause_workflow#/methods/pause_workflow/returns/properties/execution_id"]},
"group#18dea30c4dd0ecfae8847ab299e7bb8153bd5a6898ee20b6ec44a79f02ac0a36":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"18dea30c4dd0ecfae8847ab299e7bb8153bd5a6898ee20b6ec44a79f02ac0a36","unstructured":"no","targets":["method_result:pause_workflow#/methods/pause_workflow/returns/properties/revision"]},
"group#2b5706e05c266de8c0393aa99cd5e5399b035c213effc5333ccd8de8f8abb0c0":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"2b5706e05c266de8c0393aa99cd5e5399b035c213effc5333ccd8de8f8abb0c0","unstructured":"no","targets":["method_result:pause_workflow#/methods/pause_workflow/returns/properties/status"]},
"group#0ba69e08e1dafd47768d41fc2ef9293d02de1b42338a86bad0258d7433fed152":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0ba69e08e1dafd47768d41fc2ef9293d02de1b42338a86bad0258d7433fed152","unstructured":"yes","targets":["method_result:pause_workflow#/methods/pause_workflow/returns/properties/workflow_id"]},
"group#3eb9ccf868177d0d27ddebf7065de6c70d2f8c7ac6ce0e1bc4e73ac50ea3916d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3eb9ccf868177d0d27ddebf7065de6c70d2f8c7ac6ce0e1bc4e73ac50ea3916d","unstructured":"yes","targets":["method_input:query_workflows#/methods/query_workflows/args"]},
"group#2a637733b6c2cb769fe618e7ffd622569f9bc1cb6f9669637e024e6790dda4f1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2a637733b6c2cb769fe618e7ffd622569f9bc1cb6f9669637e024e6790dda4f1","unstructured":"yes","targets":["method_input:query_workflows#/methods/query_workflows/args/properties/workflow_id"]},
"group#98d521196799385258c53bb683b98e15c0b68a140cc879d0c4ccecf2fbb6e719":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"98d521196799385258c53bb683b98e15c0b68a140cc879d0c4ccecf2fbb6e719","unstructured":"yes","targets":["method_result:query_workflows#/methods/query_workflows/returns"]},
"group#8f738c4e63479431a46472dbb37f2de35f9d9e7fe43b9ed6ed5850d7c6b03b24":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8f738c4e63479431a46472dbb37f2de35f9d9e7fe43b9ed6ed5850d7c6b03b24","unstructured":"unresolved","targets":["method_result:query_workflows#/methods/query_workflows/returns/$defs/WorkflowExecutionSummary"]},
"group#7b60c9cec27433b67cbf6eb8be24a5c5edd1eb4435eb68313603fb58e9843704":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7b60c9cec27433b67cbf6eb8be24a5c5edd1eb4435eb68313603fb58e9843704","unstructured":"unresolved","targets":["method_result:query_workflows#/methods/query_workflows/returns/$defs/WorkflowSummary"]},
"group#70db0a386cb8e3add78236a1f64eadc50e3cc6385231a5fb09661f2973a3026e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"70db0a386cb8e3add78236a1f64eadc50e3cc6385231a5fb09661f2973a3026e","unstructured":"yes","targets":["method_result:query_workflows#/methods/query_workflows/returns/$defs/WorkflowSummary/properties/steps/items"]},
"group#9ab0ca7b0b4b3385af64c14a4c345634b34d7dbb751802089ec703e2eca9c415":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9ab0ca7b0b4b3385af64c14a4c345634b34d7dbb751802089ec703e2eca9c415","unstructured":"yes","targets":["method_result:query_workflows#/methods/query_workflows/returns/$defs/WorkflowSummary/properties/triggers/items"]},
"group#0bad7002beccfc08d83ba4dac051460bf6bb3c5e3e767799fe6032d10a831c2e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"0bad7002beccfc08d83ba4dac051460bf6bb3c5e3e767799fe6032d10a831c2e","unstructured":"no","targets":["method_result:query_workflows#/methods/query_workflows/returns/properties/count"]},
"group#33a991ed8a1aa91b99fc10ada5e8f29f86aa9e8924d5671b6fe6cf1e2a8d36c7":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"33a991ed8a1aa91b99fc10ada5e8f29f86aa9e8924d5671b6fe6cf1e2a8d36c7","unstructured":"unresolved","targets":["method_result:query_workflows#/methods/query_workflows/returns/properties/executions/items"]},
"group#84b80c135af70a943a59ac0a61df9e498f8660ca47fac7e4c8edbf4799fb6094":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"84b80c135af70a943a59ac0a61df9e498f8660ca47fac7e4c8edbf4799fb6094","unstructured":"unresolved","targets":["method_result:query_workflows#/methods/query_workflows/returns/properties/workflows"]},
"group#a4050597d25f35f416b8fbe1c9a0019e008516530a8855ba6f3d68874b8383b9":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a4050597d25f35f416b8fbe1c9a0019e008516530a8855ba6f3d68874b8383b9","unstructured":"unresolved","targets":["method_result:query_workflows#/methods/query_workflows/returns/properties/workflows/items"]},
"group#5de72cd266f8aa39157a4b91ea8e22f15136ffbcd40775bde938e27b70877622":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5de72cd266f8aa39157a4b91ea8e22f15136ffbcd40775bde938e27b70877622","unstructured":"unresolved","targets":["method_input:resume_workflow#/methods/resume_workflow/args"]},
"group#c3a43aeb5e99ec9ed6053ce6857e2781a47c68dfe6589246451a394c1130eac0":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c3a43aeb5e99ec9ed6053ce6857e2781a47c68dfe6589246451a394c1130eac0","unstructured":"yes","targets":["method_input:resume_workflow#/methods/resume_workflow/args/properties/execution_id"]},
"group#89e5f9183255ad1ca8128a79f3250d479862b5ae48ca662accf1d83a46a2e710":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"89e5f9183255ad1ca8128a79f3250d479862b5ae48ca662accf1d83a46a2e710","unstructured":"unresolved","targets":["method_result:resume_workflow#/methods/resume_workflow/returns"]},
"group#642c8ff5241d682436b29b943e250a057f81c6f584dab2ca7e567f4b3553ef72":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"642c8ff5241d682436b29b943e250a057f81c6f584dab2ca7e567f4b3553ef72","unstructured":"yes","targets":["method_result:resume_workflow#/methods/resume_workflow/returns/properties/execution_id"]},
"group#83b06098ddc87e68f2470e6b909a0ba186430bd0711fdf5c4dda830aa6d10c20":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"83b06098ddc87e68f2470e6b909a0ba186430bd0711fdf5c4dda830aa6d10c20","unstructured":"no","targets":["method_result:resume_workflow#/methods/resume_workflow/returns/properties/revision"]},
"group#d699b7bb42232a26602246f87ac35191b02a6609e76c1e60abe8240f6c47b963":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"d699b7bb42232a26602246f87ac35191b02a6609e76c1e60abe8240f6c47b963","unstructured":"no","targets":["method_result:resume_workflow#/methods/resume_workflow/returns/properties/status"]},
"group#c5839d0c13a8df754c39bfc0453ac9a0157ef9cde13d3893acc50681cc5170a6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c5839d0c13a8df754c39bfc0453ac9a0157ef9cde13d3893acc50681cc5170a6","unstructured":"yes","targets":["method_result:resume_workflow#/methods/resume_workflow/returns/properties/workflow_id"]},
"group#2a28d83fbe87c1238f4dff38c3a76fd243ce4614769224a86e3fb7272af5fc88":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2a28d83fbe87c1238f4dff38c3a76fd243ce4614769224a86e3fb7272af5fc88","unstructured":"yes","targets":["method_input:start_workflow#/methods/start_workflow/args"]},
"group#ff04cbb496e696ce9872ef9959ad5f763e797562f92b6348648affa2530c58ac":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ff04cbb496e696ce9872ef9959ad5f763e797562f92b6348648affa2530c58ac","unstructured":"yes","targets":["method_input:start_workflow#/methods/start_workflow/args/$defs/WorkflowExecutionParameters"]},
"group#32308e7df849e07267f73def669a7ce934887d6b951865e82f2bd66f8dcfa5fa":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"32308e7df849e07267f73def669a7ce934887d6b951865e82f2bd66f8dcfa5fa","unstructured":"yes","targets":["method_input:start_workflow#/methods/start_workflow/args/$defs/WorkflowExecutionParameters/properties/steps/items"]},
"group#8793b81e3ab97ee6ec04fbab69c50bb8b8922c6e573310083b10711a8d539bc9":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8793b81e3ab97ee6ec04fbab69c50bb8b8922c6e573310083b10711a8d539bc9","unstructured":"yes","targets":["method_input:start_workflow#/methods/start_workflow/args/properties/params/anyOf/0"]},
"group#ffb5b866795a4ccc82593a71522ad443f8784320bd40a79831a4f7944f041390":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ffb5b866795a4ccc82593a71522ad443f8784320bd40a79831a4f7944f041390","unstructured":"no","targets":["method_input:start_workflow#/methods/start_workflow/args/properties/params/anyOf/1"]},
"group#4e13617a8e4869dd6487bc9f61883cfedf547de10c7b41555f0234204b7f8895":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4e13617a8e4869dd6487bc9f61883cfedf547de10c7b41555f0234204b7f8895","unstructured":"yes","targets":["method_result:start_workflow#/methods/start_workflow/returns"]},
"group#9796b788c30a880df27b8edf4df612168091e92b87b493b96c3b4d86af016bac":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"9796b788c30a880df27b8edf4df612168091e92b87b493b96c3b4d86af016bac","unstructured":"no","targets":["method_result:start_workflow#/methods/start_workflow/returns/properties/accepted"]},
"group#4d380d7d53df915ca3c2c1d87321bdf15015526e0c72fa8ef8a3b96858871b91":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"4d380d7d53df915ca3c2c1d87321bdf15015526e0c72fa8ef8a3b96858871b91","unstructured":"yes","targets":["method_result:start_workflow#/methods/start_workflow/returns/properties/accepted_at"]},
"group#04dccccdd60a5868a11d4f5e3871fcb0f9c5475837ed5939d9bfa693a14fe936":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"04dccccdd60a5868a11d4f5e3871fcb0f9c5475837ed5939d9bfa693a14fe936","unstructured":"yes","targets":["method_result:start_workflow#/methods/start_workflow/returns/properties/execution_id"]},
"group#3cea38af2666d11d51f83437b7e3f373514933e2110efcb77100f8dc46ed736c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"3cea38af2666d11d51f83437b7e3f373514933e2110efcb77100f8dc46ed736c","unstructured":"no","targets":["method_result:start_workflow#/methods/start_workflow/returns/properties/status"]},
"group#c9a436927645ca28e620b8ea3a7abb9137d919024beef8b1ad187a43da511478":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"c9a436927645ca28e620b8ea3a7abb9137d919024beef8b1ad187a43da511478","unstructured":"yes","targets":["method_result:start_workflow#/methods/start_workflow/returns/properties/workflow_id"]}
}"####,
    }
}
// End source-owned Jev field context.
