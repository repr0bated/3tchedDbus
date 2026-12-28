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
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_5dac9394893c4379dece2853_structured-v3_4","chunk_sha256":"704ceeeddb58cf17c289c8869f3ae44695006a1be9aba52e76b2c29bf7179f3e","source_sha256":"1109884e49675d900950c286b15b57812507d69210238344f0364c4b1b236f91","source_uri":"https://raw.githubusercontent.com/usnistgov/OSCAL/2b6c31a9c9f825d1c021689f4941df0d07458239/src/metaschema/oscal_ssp_metaschema.xml","version_id":"ver_5dac9394893c4379dece2853"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":940,"context":"workflow_operation"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"observed_state","source_fingerprint":"969c987a2beb9e0288c4c0eaec90a3e04b30d711e88355e263c1ec65138c91fe","st":[64,960,1],"unstructured":"yes","semantic_type_hint":"status"} */ /// Operational status.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.workflows.status@v1"))]
    pub status: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"workflow_operation","ip":[110,900],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8765f295d3c90fecfb5ae5320078dad17bcc8a89f991c8ea37683f4002cdd715","st":[70,450,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Declared workflow pipelines.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "exp.software.plugin.workflows.workflows@v1"))]
    pub workflows: serde_json::Value,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"workflow_operation","ip":[120,880],"pii":[220,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"ba945328f3a820232947b76181148b96b041d8e5597a8a745b67eb0581eeda62","st":[70,430,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Workflow scheduler configuration.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "sch.software.plugin.workflows.config@v1"))]
    pub config: serde_json::Value,
    /// Core-materialized workflow graph/run/checkpoint records. Private; never
    /// public state and never agent or workstack records.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    #[schemars(extend("x-opdbus-private" = true, "x-oscal-subid" = "obs.software.plugin.workflows.records@v1"))]
    pub records: std::collections::BTreeMap<String, MaterializedWorkflowRecord>,
}

/// Typed core-materialization envelope for one private orchestration record.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(extend("x-opdbus-exact-json-schema" = true))]
pub struct MaterializedWorkflowRecord {
    pub revision: u64,
    pub value: serde_json::Value,
    pub owner_operation_id: String,
}

/// Input struct for StartWorkflow method.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct StartWorkflowInput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"workflow_operation","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"9395eed6c8e9d79e88d881c86938c7fe25ccb966c23196961a58161eebd182b7","st":[57,980,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Workflow ID to start
    pub workflow_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"workflow_operation","ip":[90,910],"pii":[350,650]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"280a43a5e2f29cf417730c23cf826ccf3468038ad206e31a08ce83ebf33ff37b","st":[65,930,3],"unstructured":"yes","semantic_type_hint":"structured_record"} */ /// Execution parameters require 1..=32 string steps in params.steps.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"workflow_operation","ip":[80,920],"pii":[220,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e14a2d9bc01c7eff57da3dcb80cf52bb9f1d751ca22f716a92e8076c19b54308","st":[3,870,3],"unstructured":"yes","semantic_type_hint":"collection"} */ #[schemars(length(min = 1, max = 32))]
    steps: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct QueryWorkflowsInput {
    pub workflow_id: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"workflow_operation","ip":[10,990],"pii":[100,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"501e91d5f7fd84690e1fa72508c4152a96c18e1526bdb28570a872086b831ec5","st":[57,940,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Retrieve one exact session-owned execution, including interrupted runs.
    pub execution_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct WorkflowSummary {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_2cce6fbde62d2997efd282ad_structured-v3_10","chunk_sha256":"022d39f4dfeaaa0c28d8a1726b401a0f87a0a86ff1812c91af25e69f8181768c","source_sha256":"4f9e277a177adbcca9527612ce450a33dc6096773fa229d413d801d196c61985","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_assessment-results_schema.json","version_id":"ver_2cce6fbde62d2997efd282ad"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"67d575e37cad55e70028880fb5b055d03ec17eb737e1bb3f0a39eb9257c50033","st":[57,850,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"workflow_operation","ip":[40,960],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0c2fe2d4b2f9e3d32d9a41f2610e2dcef38482694db3378ad1c25e306498669c","st":[66,950,3],"unstructured":"yes","semantic_type_hint":"text"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"workflow_operation","ip":[80,930],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fce0b10adf187ab5fc91e0d50aa3d25c31598ef8bf68af20a2343a837bd149df","st":[3,980,3],"unstructured":"yes","semantic_type_hint":"collection"} */ pub steps: Vec<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"workflow_operation","ip":[40,960],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ed2ad25d8d2b74152d04830171f627c1b571131c6865edebf32680078ac5bf91","st":[3,1000,3],"unstructured":"yes","semantic_type_hint":"collection"} */ pub triggers: Vec<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"workflow_operation","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"02eb030486a33ffe99a556d32f6c29ee4f57bb9eae9c4fa5bcd18b531d55fb3d","st":[64,960,1],"unstructured":"yes","semantic_type_hint":"status"} */ pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct QueryWorkflowsOutput {
    pub workflows: Vec<WorkflowSummary>,
    pub count: usize,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"workflow_operation","ip":[50,950],"pii":[480,520]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"43dc3fe932317a1021969c646f552a43c8d37e2d752c211d7271242cff70292f","st":[3,980,3],"unstructured":"yes","semantic_type_hint":"collection"} */ /// Bounded execution history of the exact verified caller session. Progress
    /// is query-only; no workflow state watch is provided by this contract.
    pub executions: Vec<WorkflowExecutionSummary>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"workflow_operation","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1e55ea116f402d6471c5439fa583b6450414e1f977d4330ac5c49b2fdbbb572b","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// History is bounded; a full page may omit older executions.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"workflow_operation","ip":[10,990],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"017b36f5b9eff89912dab8670bafe191b58c2231181c4523a0f7500dc572e4e0","st":[57,660,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub execution_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"workflow_operation","ip":[10,990],"pii":[60,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"08dcd110921fa7ae50ff07b67670fe5da67c3e602b014fecfbbfb6a53399e95f","st":[57,910,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub workflow_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"workflow_operation","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"d814505e597bee77deecaa2e7d9aa6c1fac98c9bd2e45876c3cb025c03dbd9b2","st":[64,960,1],"unstructured":"unresolved","semantic_type_hint":"status"} */ pub status: WorkflowExecutionStatus,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"workflow_operation","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"563e300de86cac9251a9af8e4334359a983f0ff32e17fa09125b407b66603309","st":[30,560,3],"unstructured":"no","semantic_type_hint":"unknown"} */ pub revision: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"workflow_operation","ip":[10,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"bde0f4301f4a10283bf9913f65bf7d854e1178d2d465c512f5fb83caaa9cc410","st":[68,870,3],"unstructured":"yes","semantic_type_hint":"timestamp"} */ pub accepted_at: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"workflow_operation","ip":[10,1000],"pii":[30,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"1d42866e96fffa38e806d714cdec1ccfea14fd9d9ceb774c5e57028fbcab5f51","st":[8,870,3],"unstructured":"no","semantic_type_hint":"count"} */ pub completed_steps: usize,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"workflow_operation","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"33ecda6c166b15f0f15ac89d3df3882e54e335f6c74ec4a53bd010f123b7c97e","st":[1,980,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// The current backend request may already have caused effects.
    pub in_flight: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"workflow_operation","ip":[40,960],"pii":[360,650]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7a606cc2d7705c51d16c6e67025b660bdd32c910c04cf82ae7e8a7476587491f","st":[66,580,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub reason: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"workflow_operation","decisions":{"direct_pii":[980,2450],"linkable_pii":[980,2450]},"ip":[10,990],"pii":[20,990]},"rubric":"field-context-v5-semantic-choice","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c165554d5e85543c789c507e5b6b23273a6fb4ced6d3b1b73abbbd25242fdf1f","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// Terminal episode is committed through the existing private SHM owner.
    /// False with no error means publication is pending or was not attempted.
    pub episode_committed: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"workflow_operation","ip":[60,940],"pii":[290,710]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"8c4b5726aec27027a8d75c7cb9eb684994dba0793ebacdec334a75c6791b7ba8","st":[20,1000,3],"unstructured":"yes","semantic_type_hint":"error_message"} */ /// Publication failed; execution status still describes backend effects.
    pub episode_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct WorkflowTransitionOutput {
    pub execution_id: String,
    pub workflow_id: String,
    pub status: WorkflowExecutionStatus,
    pub revision: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"workflow_operation","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2ae7147d67a3a27ed33f39f861c2f9c492ce5215ee3c5daaf73d9b69ef871a4a","st":[1,990,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// Pause/cancel takes effect after the dispatched step settles. It never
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"workflow_operation","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4d357bce9f3430f7398a07d1ce8322f6a62b6593efcbf00145a9cd6ba9b0c5f3","st":[57,960,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Workflow ID to pause
    pub workflow_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"workflow_operation","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fce2e4d28f4bcda86f56d9d716cd313c9bdf63270ebf759b52bf1caf4499cd74","st":[57,720,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Required when this session has multiple active runs of the workflow.
    pub execution_id: Option<String>,
}

/// Input struct for ResumeWorkflow method.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ResumeWorkflowInput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"workflow_operation","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"29c995213ba6711caf5101b247b31d580182cefead59735c2e327315e50d8ed6","st":[57,960,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Workflow ID to resume
    pub workflow_id: String,
    pub execution_id: Option<String>,
}

/// Input struct for CancelWorkflow method.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct CancelWorkflowInput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"workflow_operation","ip":[0,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dec5695958def2a56b59498fcb73d84e695de3c3a4f4ea2dbc9108d73f259592","st":[57,960,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Workflow ID to cancel
    pub workflow_id: String,
    pub execution_id: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"workflow_operation","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"c7b428c566d8fcea452481e1cec77f3f89da62b5459fd5ce829aacc90aa79e26","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// Force cancel even if running
    #[serde(default)]
    pub force: bool,
}

// ── Object-graph workflow contract DTOs ─────────────────────────────────────

#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DiscoveryInput {
    /// Optional exact plugin ID filter. Omission lists every eligible sealed plugin.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plugin_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UnresolvedObject {
    pub plugin_id: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NodeDiscoveryOutput {
    pub catalog_revision: String,
    pub policy_revision: u64,
    pub nodes: Vec<op_agents::object_graph::ObjectNode>,
    pub unresolved: Vec<UnresolvedObject>,
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WorkflowValidationIssue {
    pub code: String,
    pub message: String,
    pub node_id: Option<String>,
    pub port: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WorkflowValidationOutput {
    pub workflow_id: String,
    pub version: u64,
    pub valid: bool,
    pub content_digest: Option<String>,
    pub topological_order: Vec<String>,
    pub issues: Vec<WorkflowValidationIssue>,
    /// Sealed catalog plugins whose schema/object could not be read. Never
    /// silently omitted or replaced with fabricated nodes.
    pub unresolved_plugins: Vec<UnresolvedObject>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PutWorkflowInput {
    /// Required for update; must equal the committed head revision. Absent for create.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_revision: Option<u64>,
    pub workflow: op_agents::object_graph::ObjectWorkflow,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct IdInput {
    pub id: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PageInput {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum WorkflowMethodOutcome {
    Available,
    Unavailable,
    NeedsReview,
    Refused,
    NotFound,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WorkflowGraphHead {
    pub workflow_id: String,
    pub version: u64,
    pub status: op_agents::object_graph::DefinitionStatus,
    pub content_digest: String,
    pub lead_agent: op_agents::object_graph::LeadAgentSelector,
    pub component: String,
    pub catalog_revision: String,
    pub policy_revision: u64,
    pub revision: u64,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WorkflowGraphOutput {
    pub outcome: WorkflowMethodOutcome,
    pub workflow: Option<op_agents::object_graph::ObjectWorkflow>,
    pub head: Option<WorkflowGraphHead>,
    pub revision: Option<u64>,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WorkflowGraphPage {
    pub outcome: WorkflowMethodOutcome,
    pub workflows: Vec<WorkflowGraphHead>,
    pub next_after: Option<String>,
    pub truncated: bool,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WorkflowRunPage {
    pub outcome: WorkflowMethodOutcome,
    pub runs: Vec<WorkflowRunSummaryOutput>,
    pub next_after: Option<String>,
    pub truncated: bool,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WorkflowCheckpointPage {
    pub outcome: WorkflowMethodOutcome,
    pub checkpoints: Vec<op_agents::object_graph::PendingCheckpoint>,
    pub next_after: Option<String>,
    pub truncated: bool,
    pub reason: Option<String>,
}

/// Safe structured activity detail. Never contains raw arguments, secrets or
/// private tool output.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WorkflowActivityDetail {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reservation_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remaining_budget: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_fence: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_deadline: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub condition: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observation_revision: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WorkflowActivityEntry {
    pub workflow_id: String,
    pub run_id: String,
    pub task_id: Option<String>,
    pub node_id: Option<String>,
    pub sequence: u64,
    pub kind: String,
    pub status: String,
    pub operation_id: Option<String>,
    pub receipt_ref: Option<op_agents::object_graph::ReceiptRef>,
    pub detail: WorkflowActivityDetail,
    pub created_at: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WorkflowActivityInput {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workflow_id: Option<String>,
    /// Stable composite cursor run id; absent for the first page or an exact run_id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_run_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_sequence: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WorkflowActivityPointInput {
    pub run_id: String,
    pub sequence: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WorkflowActivityPage {
    pub outcome: WorkflowMethodOutcome,
    pub activity: Vec<WorkflowActivityEntry>,
    /// Next composite cursor: pass as after_run_id + after_sequence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_run_id: Option<String>,
    pub next_sequence: Option<u64>,
    pub truncated: bool,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WorkflowActivityOutput {
    pub outcome: WorkflowMethodOutcome,
    pub entry: Option<WorkflowActivityEntry>,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DisableWorkflowInput {
    pub workflow_id: String,
    pub expected_revision: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RunWorkflowInput {
    pub workflow_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workflow_version: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budget_max_tasks: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deadline_seconds: Option<u64>,
    /// Standalone root (defaults to the new run ID) or an existing shared root.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_id: Option<String>,
    /// Child run: inherits the parent's root and never gets fresh allowance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_run_id: Option<String>,
    /// Optional workstack root linkage; never a fresh budget allowance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workstack_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RunWorkflowNodeInput {
    pub run_id: String,
    pub node_id: String,
    pub expected_revision: u64,
    /// Optional caller-supplied root pin; must match the durable run root.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_id: Option<String>,
    /// Optional workstack linkage; must match the durable run linkage.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workstack_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RunControlInput {
    pub run_id: String,
    #[serde(default)]
    pub force: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReadyPortStatus {
    pub name: String,
    pub required: bool,
    pub bound: bool,
    /// `argument`, `connection:<node>:<port>`, `default`, `checkpoint` or absent.
    pub source: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReadyWorkflowNode {
    pub node_id: String,
    pub plugin_id: String,
    pub object_path: String,
    pub binding: op_agents::object_graph::ObjectBinding,
    pub schema_hash: String,
    pub schema_version: String,
    pub policy_revision: u64,
    pub condition: Option<op_agents::object_graph::NodeCondition>,
    pub input_ports: Vec<ReadyPortStatus>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WorkflowRunSummaryOutput {
    pub run_id: String,
    pub workflow_id: String,
    pub workflow_version: u64,
    pub content_digest: String,
    pub status: op_agents::object_graph::WorkflowRunStatus,
    pub revision: u64,
    pub accepted_at: String,
    pub root_id: String,
    #[serde(default)]
    pub parent_run_id: Option<String>,
    #[serde(default)]
    pub workstack_id: Option<String>,
    #[serde(default)]
    pub reservation_id: String,
    #[serde(default)]
    pub budget_max_tasks: u32,
    #[serde(default)]
    pub budget_deadline: Option<String>,
    pub lead_agent: op_agents::object_graph::LeadAgentSelector,
    pub catalog_revision: String,
    pub policy_revision: u64,
    pub tasks: Vec<op_agents::object_graph::WorkflowTask>,
    pub reason: Option<String>,
    pub pending_checkpoints: u32,
    /// Deterministic ready-node facts for the lead step.
    #[serde(default)]
    pub ready_nodes: Vec<ReadyWorkflowNode>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ResumeCheckpointInput {
    pub checkpoint_id: String,
    pub expected_revision: u64,
    pub decision: op_agents::object_graph::CheckpointDecision,
}

impl Default for WorkflowsState {
    fn default() -> Self {
        Self {
            status: "active".to_string(),
            workflows: serde_json::json!([{"id": "deploy", "name": "Deploy Pipeline", "steps": ["build", "test", "deploy"], "triggers": ["push", "manual"], "status": "idle"}, {"id": "backup", "name": "System Backup", "steps": ["snapshot", "archive", "verify"], "triggers": ["cron"], "status": "idle"}, {"id": "embedding-sync", "name": "Embedding Pipeline Sync", "steps": ["ingest", "chunk", "embed", "store"], "triggers": ["webhook"], "status": "idle"}]),
            config: serde_json::json!({"max_concurrent": 2, "step_timeout_secs": 120, "execution_capacity": 64, "max_steps": 32, "retry_count": 0}),
            records: std::collections::BTreeMap::new(),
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
            records: std::collections::BTreeMap::new(),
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
                matches!(
                    capability,
                    "workflows.read"
                        | "workflows.write"
                        | "workflows.graph.read"
                        | "workflows.graph.author"
                        | "workflows.graph.execute"
                        | "workflows.graph.control"
                        | "workflows.checkpoint.observe"
                        | "workflows.checkpoint.control"
                        | "workflows.activity.observe"
                )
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

    // Object-graph discovery / preview / validation (graph read capability).
    schema.methods.insert(
        "discover_nodes".to_string(),
        method_decl_from_schemars_with_output::<DiscoveryInput, NodeDiscoveryOutput>(
            "discover_nodes",
            op_state_store::SideEffect::Read,
            true,
            "workflows.graph.read",
            "obs.software.plugin.workflows.discover@v1",
        ),
    );
    schema.methods.insert(
        "preview_workflow".to_string(),
        method_decl_from_schemars_with_output::<
            op_agents::object_graph::ObjectWorkflow,
            WorkflowValidationOutput,
        >(
            "preview_workflow",
            op_state_store::SideEffect::Read,
            true,
            "workflows.graph.read",
            "obs.software.plugin.workflows.preview@v1",
        ),
    );
    schema.methods.insert(
        "validate_workflow".to_string(),
        method_decl_from_schemars_with_output::<
            op_agents::object_graph::ObjectWorkflow,
            WorkflowValidationOutput,
        >(
            "validate_workflow",
            op_state_store::SideEffect::Read,
            true,
            "workflows.graph.read",
            "obs.software.plugin.workflows.validate@v1",
        ),
    );

    // Immutable graph authoring (distinct from execution).
    schema.methods.insert(
        "create_workflow".to_string(),
        method_decl_from_schemars_with_output::<PutWorkflowInput, WorkflowGraphOutput>(
            "create_workflow",
            op_state_store::SideEffect::Mutation,
            false,
            "workflows.graph.author",
            "mut.software.plugin.workflows.create@v1",
        ),
    );
    schema.methods.insert(
        "update_workflow".to_string(),
        method_decl_from_schemars_with_output::<PutWorkflowInput, WorkflowGraphOutput>(
            "update_workflow",
            op_state_store::SideEffect::Mutation,
            false,
            "workflows.graph.author",
            "mut.software.plugin.workflows.update@v1",
        ),
    );
    schema.methods.insert(
        "disable_workflow".to_string(),
        method_decl_from_schemars_with_output::<DisableWorkflowInput, WorkflowGraphOutput>(
            "disable_workflow",
            op_state_store::SideEffect::Mutation,
            false,
            "workflows.graph.author",
            "mut.software.plugin.workflows.disable@v1",
        ),
    );
    schema.methods.insert(
        "get_workflow".to_string(),
        method_decl_from_schemars_with_output::<IdInput, WorkflowGraphOutput>(
            "get_workflow",
            op_state_store::SideEffect::Read,
            true,
            "workflows.graph.read",
            "obs.software.plugin.workflows.get@v1",
        ),
    );
    schema.methods.insert(
        "list_workflows".to_string(),
        method_decl_from_schemars_with_output::<PageInput, WorkflowGraphPage>(
            "list_workflows",
            op_state_store::SideEffect::Read,
            true,
            "workflows.graph.read",
            "obs.software.plugin.workflows.list@v1",
        ),
    );

    // Distinct execution and control capabilities.
    schema.methods.insert(
        "run_workflow".to_string(),
        method_decl_from_schemars_with_output::<RunWorkflowInput, WorkflowRunSummaryOutput>(
            "run_workflow",
            op_state_store::SideEffect::Mutation,
            false,
            "workflows.graph.execute",
            "mut.software.plugin.workflows.run@v1",
        ),
    );
    schema.methods.insert(
        "run_workflow_node".to_string(),
        method_decl_from_schemars_with_output::<RunWorkflowNodeInput, WorkflowRunSummaryOutput>(
            "run_workflow_node",
            op_state_store::SideEffect::Mutation,
            false,
            "workflows.graph.execute",
            "mut.software.plugin.workflows.run-node@v1",
        ),
    );
    schema.methods.insert(
        "pause_workflow_run".to_string(),
        method_decl_from_schemars_with_output::<RunControlInput, WorkflowRunSummaryOutput>(
            "pause_workflow_run",
            op_state_store::SideEffect::Mutation,
            false,
            "workflows.graph.control",
            "mut.software.plugin.workflows.pause-run@v1",
        ),
    );
    schema.methods.insert(
        "resume_workflow_run".to_string(),
        method_decl_from_schemars_with_output::<RunControlInput, WorkflowRunSummaryOutput>(
            "resume_workflow_run",
            op_state_store::SideEffect::Mutation,
            false,
            "workflows.graph.control",
            "mut.software.plugin.workflows.resume-run@v1",
        ),
    );
    schema.methods.insert(
        "cancel_workflow_run".to_string(),
        method_decl_from_schemars_with_output::<RunControlInput, WorkflowRunSummaryOutput>(
            "cancel_workflow_run",
            op_state_store::SideEffect::Mutation,
            false,
            "workflows.graph.control",
            "mut.software.plugin.workflows.cancel-run@v1",
        ),
    );
    schema.methods.insert(
        "get_workflow_run".to_string(),
        method_decl_from_schemars_with_output::<IdInput, WorkflowRunSummaryOutput>(
            "get_workflow_run",
            op_state_store::SideEffect::Read,
            true,
            "workflows.graph.read",
            "obs.software.plugin.workflows.get-run@v1",
        ),
    );
    schema.methods.insert(
        "list_workflow_runs".to_string(),
        method_decl_from_schemars_with_output::<PageInput, WorkflowRunPage>(
            "list_workflow_runs",
            op_state_store::SideEffect::Read,
            true,
            "workflows.graph.read",
            "obs.software.plugin.workflows.list-runs@v1",
        ),
    );

    // Durable approval/input gates are discovered through scoped state and
    // consumed only with the exact pending approver capability.
    schema.methods.insert(
        "list_pending_checkpoints".to_string(),
        method_decl_from_schemars_with_output::<PageInput, WorkflowCheckpointPage>(
            "list_pending_checkpoints",
            op_state_store::SideEffect::Read,
            true,
            "workflows.checkpoint.observe",
            "obs.software.plugin.workflows.checkpoints@v1",
        ),
    );
    schema.methods.insert(
        "resume_checkpoint".to_string(),
        method_decl_from_schemars_with_output::<
            ResumeCheckpointInput,
            WorkflowRunSummaryOutput,
        >(
            "resume_checkpoint",
            op_state_store::SideEffect::Mutation,
            false,
            "workflows.checkpoint.control",
            "mut.software.plugin.workflows.resume-checkpoint@v1",
        ),
    );

    // Scoped workflow/run/task/attempt/lease/checkpoint activity.
    schema.methods.insert(
        "list_workflow_activity".to_string(),
        method_decl_from_schemars_with_output::<WorkflowActivityInput, WorkflowActivityPage>(
            "list_workflow_activity",
            op_state_store::SideEffect::Read,
            true,
            "workflows.activity.observe",
            "obs.software.plugin.workflows.activity-list@v1",
        ),
    );
    schema.methods.insert(
        "get_workflow_activity".to_string(),
        method_decl_from_schemars_with_output::<
            WorkflowActivityPointInput,
            WorkflowActivityOutput,
        >(
            "get_workflow_activity",
            op_state_store::SideEffect::Read,
            true,
            "workflows.activity.observe",
            "obs.software.plugin.workflows.activity-get@v1",
        ),
    );

    for (id, description) in [
        (
            "workflows.graph.read",
            "Grants: discover_nodes, preview_workflow, validate_workflow, get_workflow, list_workflows, get_workflow_run, list_workflow_runs.",
        ),
        (
            "workflows.graph.author",
            "Grants: create_workflow, update_workflow, disable_workflow. Never execution.",
        ),
        (
            "workflows.graph.execute",
            "Grants: run_workflow, run_workflow_node. Does not grant graph authoring.",
        ),
        (
            "workflows.graph.control",
            "Grants: pause_workflow_run, resume_workflow_run, cancel_workflow_run.",
        ),
        (
            "workflows.checkpoint.observe",
            "Grants: list_pending_checkpoints.",
        ),
        (
            "workflows.checkpoint.control",
            "Grants: resume_checkpoint with the exact pending approver capability.",
        ),
        (
            "workflows.activity.observe",
            "Grants: list_workflow_activity, get_workflow_activity.",
        ),
    ] {
        schema.capabilities.insert(
            id.to_string(),
            CapabilityDecl {
                id: id.to_string(),
                description: description.to_string(),
            },
        );
    }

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
                "Legacy grants: start_workflow, pause_workflow, resume_workflow, cancel_workflow."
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
        "discover_nodes"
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
        | "get_workflow_activity" => {
            anyhow::bail!(
                "workflows.{method} requires the verified bridge workflow controller"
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
        contract_sha256: "7af417db6532cea39b8a0687bff747468977579886f7a8c3b83e2a99b22d7ae8",
        annotations_json: r####"{
"group#969c987a2beb9e0288c4c0eaec90a3e04b30d711e88355e263c1ec65138c91fe":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_5dac9394893c4379dece2853_structured-v3_4","chunk_sha256":"704ceeeddb58cf17c289c8869f3ae44695006a1be9aba52e76b2c29bf7179f3e","source_sha256":"1109884e49675d900950c286b15b57812507d69210238344f0364c4b1b236f91","source_uri":"https://raw.githubusercontent.com/usnistgov/OSCAL/2b6c31a9c9f825d1c021689f4941df0d07458239/src/metaschema/oscal_ssp_metaschema.xml","version_id":"ver_5dac9394893c4379dece2853"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":940,"context":"workflow_operation"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"observed_state","source_fingerprint":"969c987a2beb9e0288c4c0eaec90a3e04b30d711e88355e263c1ec65138c91fe","st":[64,960,1],"unstructured":"yes","targets":["state#/fields/status"]},
"group#8765f295d3c90fecfb5ae5320078dad17bcc8a89f991c8ea37683f4002cdd715":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"workflow_operation","ip":[110,900],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8765f295d3c90fecfb5ae5320078dad17bcc8a89f991c8ea37683f4002cdd715","st":[70,450,3],"unstructured":"yes","targets":["state#/fields/workflows"]},
"group#ba945328f3a820232947b76181148b96b041d8e5597a8a745b67eb0581eeda62":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"workflow_operation","ip":[120,880],"pii":[220,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"ba945328f3a820232947b76181148b96b041d8e5597a8a745b67eb0581eeda62","st":[70,430,3],"unstructured":"yes","targets":["state#/fields/config"]},
"group#9395eed6c8e9d79e88d881c86938c7fe25ccb966c23196961a58161eebd182b7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"workflow_operation","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"9395eed6c8e9d79e88d881c86938c7fe25ccb966c23196961a58161eebd182b7","st":[57,980,3],"unstructured":"yes","targets":["method_input:start_workflow#/methods/start_workflow/args/properties/workflow_id"]},
"group#280a43a5e2f29cf417730c23cf826ccf3468038ad206e31a08ce83ebf33ff37b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"workflow_operation","ip":[90,910],"pii":[350,650]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"280a43a5e2f29cf417730c23cf826ccf3468038ad206e31a08ce83ebf33ff37b","st":[65,930,3],"unstructured":"yes","targets":["method_input:start_workflow#/methods/start_workflow/args/properties/params"]},
"group#e14a2d9bc01c7eff57da3dcb80cf52bb9f1d751ca22f716a92e8076c19b54308":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"workflow_operation","ip":[80,920],"pii":[220,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e14a2d9bc01c7eff57da3dcb80cf52bb9f1d751ca22f716a92e8076c19b54308","st":[3,870,3],"unstructured":"yes","targets":["method_input:start_workflow#/methods/start_workflow/args/$defs/WorkflowExecutionParameters/properties/steps"]},
"group#501e91d5f7fd84690e1fa72508c4152a96c18e1526bdb28570a872086b831ec5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"workflow_operation","ip":[10,990],"pii":[100,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"501e91d5f7fd84690e1fa72508c4152a96c18e1526bdb28570a872086b831ec5","st":[57,940,3],"unstructured":"yes","targets":["method_input:query_workflows#/methods/query_workflows/args/properties/execution_id"]},
"group#67d575e37cad55e70028880fb5b055d03ec17eb737e1bb3f0a39eb9257c50033":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_2cce6fbde62d2997efd282ad_structured-v3_10","chunk_sha256":"022d39f4dfeaaa0c28d8a1726b401a0f87a0a86ff1812c91af25e69f8181768c","source_sha256":"4f9e277a177adbcca9527612ce450a33dc6096773fa229d413d801d196c61985","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_assessment-results_schema.json","version_id":"ver_2cce6fbde62d2997efd282ad"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"67d575e37cad55e70028880fb5b055d03ec17eb737e1bb3f0a39eb9257c50033","st":[57,850,3],"unstructured":"yes","targets":["method_result:query_workflows#/methods/query_workflows/returns/$defs/WorkflowSummary/properties/id"]},
"group#0c2fe2d4b2f9e3d32d9a41f2610e2dcef38482694db3378ad1c25e306498669c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"workflow_operation","ip":[40,960],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0c2fe2d4b2f9e3d32d9a41f2610e2dcef38482694db3378ad1c25e306498669c","st":[66,950,3],"unstructured":"yes","targets":["method_result:query_workflows#/methods/query_workflows/returns/$defs/WorkflowSummary/properties/name"]},
"group#fce0b10adf187ab5fc91e0d50aa3d25c31598ef8bf68af20a2343a837bd149df":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"workflow_operation","ip":[80,930],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fce0b10adf187ab5fc91e0d50aa3d25c31598ef8bf68af20a2343a837bd149df","st":[3,980,3],"unstructured":"yes","targets":["method_result:query_workflows#/methods/query_workflows/returns/$defs/WorkflowSummary/properties/steps"]},
"group#ed2ad25d8d2b74152d04830171f627c1b571131c6865edebf32680078ac5bf91":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"workflow_operation","ip":[40,960],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ed2ad25d8d2b74152d04830171f627c1b571131c6865edebf32680078ac5bf91","st":[3,1000,3],"unstructured":"yes","targets":["method_result:query_workflows#/methods/query_workflows/returns/$defs/WorkflowSummary/properties/triggers"]},
"group#02eb030486a33ffe99a556d32f6c29ee4f57bb9eae9c4fa5bcd18b531d55fb3d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"workflow_operation","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"02eb030486a33ffe99a556d32f6c29ee4f57bb9eae9c4fa5bcd18b531d55fb3d","st":[64,960,1],"unstructured":"yes","targets":["method_result:query_workflows#/methods/query_workflows/returns/$defs/WorkflowSummary/properties/status"]},
"group#43dc3fe932317a1021969c646f552a43c8d37e2d752c211d7271242cff70292f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"workflow_operation","ip":[50,950],"pii":[480,520]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"43dc3fe932317a1021969c646f552a43c8d37e2d752c211d7271242cff70292f","st":[3,980,3],"unstructured":"yes","targets":["method_result:query_workflows#/methods/query_workflows/returns/properties/executions"]},
"group#1e55ea116f402d6471c5439fa583b6450414e1f977d4330ac5c49b2fdbbb572b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"workflow_operation","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1e55ea116f402d6471c5439fa583b6450414e1f977d4330ac5c49b2fdbbb572b","st":[1,1000,3],"unstructured":"no","targets":["method_result:query_workflows#/methods/query_workflows/returns/properties/executions_truncated"]},
"group#017b36f5b9eff89912dab8670bafe191b58c2231181c4523a0f7500dc572e4e0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"workflow_operation","ip":[10,990],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"017b36f5b9eff89912dab8670bafe191b58c2231181c4523a0f7500dc572e4e0","st":[57,660,3],"unstructured":"yes","targets":["method_result:query_workflows#/methods/query_workflows/returns/$defs/WorkflowExecutionSummary/properties/execution_id"]},
"group#08dcd110921fa7ae50ff07b67670fe5da67c3e602b014fecfbbfb6a53399e95f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"workflow_operation","ip":[10,990],"pii":[60,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"08dcd110921fa7ae50ff07b67670fe5da67c3e602b014fecfbbfb6a53399e95f","st":[57,910,3],"unstructured":"yes","targets":["method_result:query_workflows#/methods/query_workflows/returns/$defs/WorkflowExecutionSummary/properties/workflow_id"]},
"group#d814505e597bee77deecaa2e7d9aa6c1fac98c9bd2e45876c3cb025c03dbd9b2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"workflow_operation","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"d814505e597bee77deecaa2e7d9aa6c1fac98c9bd2e45876c3cb025c03dbd9b2","st":[64,960,1],"unstructured":"unresolved","targets":["method_result:query_workflows#/methods/query_workflows/returns/$defs/WorkflowExecutionSummary/properties/status"]},
"group#563e300de86cac9251a9af8e4334359a983f0ff32e17fa09125b407b66603309":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"workflow_operation","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"563e300de86cac9251a9af8e4334359a983f0ff32e17fa09125b407b66603309","st":[30,560,3],"unstructured":"no","targets":["method_result:query_workflows#/methods/query_workflows/returns/$defs/WorkflowExecutionSummary/properties/revision"]},
"group#bde0f4301f4a10283bf9913f65bf7d854e1178d2d465c512f5fb83caaa9cc410":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"workflow_operation","ip":[10,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"bde0f4301f4a10283bf9913f65bf7d854e1178d2d465c512f5fb83caaa9cc410","st":[68,870,3],"unstructured":"yes","targets":["method_result:query_workflows#/methods/query_workflows/returns/$defs/WorkflowExecutionSummary/properties/accepted_at"]},
"group#1d42866e96fffa38e806d714cdec1ccfea14fd9d9ceb774c5e57028fbcab5f51":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"workflow_operation","ip":[10,1000],"pii":[30,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"1d42866e96fffa38e806d714cdec1ccfea14fd9d9ceb774c5e57028fbcab5f51","st":[8,870,3],"unstructured":"no","targets":["method_result:query_workflows#/methods/query_workflows/returns/$defs/WorkflowExecutionSummary/properties/completed_steps"]},
"group#33ecda6c166b15f0f15ac89d3df3882e54e335f6c74ec4a53bd010f123b7c97e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"workflow_operation","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"33ecda6c166b15f0f15ac89d3df3882e54e335f6c74ec4a53bd010f123b7c97e","st":[1,980,3],"unstructured":"no","targets":["method_result:query_workflows#/methods/query_workflows/returns/$defs/WorkflowExecutionSummary/properties/in_flight"]},
"group#7a606cc2d7705c51d16c6e67025b660bdd32c910c04cf82ae7e8a7476587491f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"workflow_operation","ip":[40,960],"pii":[360,650]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7a606cc2d7705c51d16c6e67025b660bdd32c910c04cf82ae7e8a7476587491f","st":[66,580,3],"unstructured":"yes","targets":["method_result:query_workflows#/methods/query_workflows/returns/$defs/WorkflowExecutionSummary/properties/reason"]},
"group#c165554d5e85543c789c507e5b6b23273a6fb4ced6d3b1b73abbbd25242fdf1f":{"direct_pii":"no","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"workflow_operation","decisions":{"direct_pii":[980,2450],"linkable_pii":[980,2450]},"ip":[10,990],"pii":[20,990]},"rubric":"field-context-v5-semantic-choice","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c165554d5e85543c789c507e5b6b23273a6fb4ced6d3b1b73abbbd25242fdf1f","st":[1,1000,3],"unstructured":"no","targets":["method_result:query_workflows#/methods/query_workflows/returns/$defs/WorkflowExecutionSummary/properties/episode_committed"]},
"group#8c4b5726aec27027a8d75c7cb9eb684994dba0793ebacdec334a75c6791b7ba8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"workflow_operation","ip":[60,940],"pii":[290,710]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"8c4b5726aec27027a8d75c7cb9eb684994dba0793ebacdec334a75c6791b7ba8","st":[20,1000,3],"unstructured":"yes","targets":["method_result:query_workflows#/methods/query_workflows/returns/$defs/WorkflowExecutionSummary/properties/episode_error"]},
"group#2ae7147d67a3a27ed33f39f861c2f9c492ce5215ee3c5daaf73d9b69ef871a4a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"workflow_operation","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2ae7147d67a3a27ed33f39f861c2f9c492ce5215ee3c5daaf73d9b69ef871a4a","st":[1,990,3],"unstructured":"no","targets":["method_result:cancel_workflow#/methods/cancel_workflow/returns/properties/in_flight","method_result:pause_workflow#/methods/pause_workflow/returns/properties/in_flight","method_result:resume_workflow#/methods/resume_workflow/returns/properties/in_flight"]},
"group#4d357bce9f3430f7398a07d1ce8322f6a62b6593efcbf00145a9cd6ba9b0c5f3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"workflow_operation","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4d357bce9f3430f7398a07d1ce8322f6a62b6593efcbf00145a9cd6ba9b0c5f3","st":[57,960,3],"unstructured":"yes","targets":["method_input:pause_workflow#/methods/pause_workflow/args/properties/workflow_id"]},
"group#fce2e4d28f4bcda86f56d9d716cd313c9bdf63270ebf759b52bf1caf4499cd74":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"workflow_operation","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fce2e4d28f4bcda86f56d9d716cd313c9bdf63270ebf759b52bf1caf4499cd74","st":[57,720,3],"unstructured":"yes","targets":["method_input:pause_workflow#/methods/pause_workflow/args/properties/execution_id"]},
"group#29c995213ba6711caf5101b247b31d580182cefead59735c2e327315e50d8ed6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"workflow_operation","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"29c995213ba6711caf5101b247b31d580182cefead59735c2e327315e50d8ed6","st":[57,960,3],"unstructured":"yes","targets":["method_input:resume_workflow#/methods/resume_workflow/args/properties/workflow_id"]},
"group#dec5695958def2a56b59498fcb73d84e695de3c3a4f4ea2dbc9108d73f259592":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"workflow_operation","ip":[0,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dec5695958def2a56b59498fcb73d84e695de3c3a4f4ea2dbc9108d73f259592","st":[57,960,3],"unstructured":"yes","targets":["method_input:cancel_workflow#/methods/cancel_workflow/args/properties/workflow_id"]},
"group#c7b428c566d8fcea452481e1cec77f3f89da62b5459fd5ce829aacc90aa79e26":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"workflow_operation","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"c7b428c566d8fcea452481e1cec77f3f89da62b5459fd5ce829aacc90aa79e26","st":[1,1000,3],"unstructured":"no","targets":["method_input:cancel_workflow#/methods/cancel_workflow/args/properties/force"]},
"group#7a23baf0386901667fcc7f7735f5b1b970803d417d2c02bec1df8218c44847d5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"workflow_operation","ip":[10,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7a23baf0386901667fcc7f7735f5b1b970803d417d2c02bec1df8218c44847d5","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:cancel_workflow#/methods/cancel_workflow/args"]},
"group#538e208cfd502052c7f5241d972f2a29f5d4aca75ed3d263e57483fd1be9997d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"workflow_operation","ip":[0,1000],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"538e208cfd502052c7f5241d972f2a29f5d4aca75ed3d263e57483fd1be9997d","st":[57,840,3],"unstructured":"yes","targets":["method_input:cancel_workflow#/methods/cancel_workflow/args/properties/execution_id"]},
"group#a09c39ceb7ce35612b34588d6b27b591cdb906ea3086efa6b026e34d0212eb8c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"workflow_operation","ip":[10,990],"pii":[160,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a09c39ceb7ce35612b34588d6b27b591cdb906ea3086efa6b026e34d0212eb8c","st":[65,1000,2],"unstructured":"yes","targets":["method_result:cancel_workflow#/methods/cancel_workflow/returns"]},
"group#ee083d619e0aac39c649684f4f332234e8c64521819e05d10496eb51725033cc":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"workflow_operation","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ee083d619e0aac39c649684f4f332234e8c64521819e05d10496eb51725033cc","st":[64,890,3],"unstructured":"unresolved","targets":["method_result:cancel_workflow#/methods/cancel_workflow/returns/$defs/WorkflowExecutionStatus","method_result:pause_workflow#/methods/pause_workflow/returns/$defs/WorkflowExecutionStatus","method_result:query_workflows#/methods/query_workflows/returns/$defs/WorkflowExecutionStatus","method_result:resume_workflow#/methods/resume_workflow/returns/$defs/WorkflowExecutionStatus","method_result:start_workflow#/methods/start_workflow/returns/$defs/WorkflowExecutionStatus"]},
"group#510108fd9c1eb5c81b6ea0e83b4f1bcc879b1eb1641e51fd462c15d4cee1879e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"workflow_operation","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"510108fd9c1eb5c81b6ea0e83b4f1bcc879b1eb1641e51fd462c15d4cee1879e","st":[57,770,3],"unstructured":"yes","targets":["method_result:cancel_workflow#/methods/cancel_workflow/returns/properties/execution_id"]},
"group#9fdadf2ea6ee8763b0ed0e4855caff2f314433d82ff57b08f2320093b80e0516":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"workflow_operation","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9fdadf2ea6ee8763b0ed0e4855caff2f314433d82ff57b08f2320093b80e0516","st":[76,520,3],"unstructured":"no","targets":["method_result:cancel_workflow#/methods/cancel_workflow/returns/properties/revision"]},
"group#c987e351750f5fe699671d221d902c061c4c973e349a0f2a53c7f1e5dee6dc48":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"workflow_operation","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c987e351750f5fe699671d221d902c061c4c973e349a0f2a53c7f1e5dee6dc48","st":[64,960,1],"unstructured":"no","targets":["method_result:cancel_workflow#/methods/cancel_workflow/returns/properties/status"]},
"group#694faeb19086428671a2194b7f95de850e3569be7f9cc2d11304e10d9496a780":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"workflow_operation","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"694faeb19086428671a2194b7f95de850e3569be7f9cc2d11304e10d9496a780","st":[57,910,3],"unstructured":"yes","targets":["method_result:cancel_workflow#/methods/cancel_workflow/returns/properties/workflow_id"]},
"group#b66595cea6fa3fd073aacbd9201b3927c29e976bffffd43009a1f8feefddfc04":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"workflow_operation","ip":[10,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b66595cea6fa3fd073aacbd9201b3927c29e976bffffd43009a1f8feefddfc04","st":[65,1000,2],"unstructured":"yes","targets":["method_input:pause_workflow#/methods/pause_workflow/args"]},
"group#0b417c9419e02538c551acd7ea794ca914784778bfa67fa7520a6bd28588539c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"workflow_operation","ip":[20,980],"pii":[160,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0b417c9419e02538c551acd7ea794ca914784778bfa67fa7520a6bd28588539c","st":[65,1000,2],"unstructured":"yes","targets":["method_result:pause_workflow#/methods/pause_workflow/returns"]},
"group#6c18051ed11069f4b917439480d5e4560684352ca7335c5c263b4bf432e2d4ad":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"workflow_operation","ip":[10,1000],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"6c18051ed11069f4b917439480d5e4560684352ca7335c5c263b4bf432e2d4ad","st":[57,760,3],"unstructured":"yes","targets":["method_result:pause_workflow#/methods/pause_workflow/returns/properties/execution_id"]},
"group#3da01ef16b2791f8c460bfa0ffe944df09b4337498419665aca579ba299a7156":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"workflow_operation","ip":[0,1000],"pii":[30,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3da01ef16b2791f8c460bfa0ffe944df09b4337498419665aca579ba299a7156","st":[76,540,3],"unstructured":"no","targets":["method_result:pause_workflow#/methods/pause_workflow/returns/properties/revision"]},
"group#898c7565de6ff5ddda6531d5a296cd1abdc6ae569f61bf42236301e8827ab19e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"workflow_operation","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"898c7565de6ff5ddda6531d5a296cd1abdc6ae569f61bf42236301e8827ab19e","st":[64,960,1],"unstructured":"no","targets":["method_result:pause_workflow#/methods/pause_workflow/returns/properties/status"]},
"group#a05ed4165046c09c673e291cac1ce6630402b949409630ea7c6f2e8503d5a1e4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"workflow_operation","ip":[20,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a05ed4165046c09c673e291cac1ce6630402b949409630ea7c6f2e8503d5a1e4","st":[57,880,3],"unstructured":"yes","targets":["method_result:pause_workflow#/methods/pause_workflow/returns/properties/workflow_id"]},
"group#2debcdd11bd88d58d72047e778177a3856537574603b495cd84d9960347c3b29":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"workflow_operation","ip":[20,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2debcdd11bd88d58d72047e778177a3856537574603b495cd84d9960347c3b29","st":[65,1000,2],"unstructured":"yes","targets":["method_input:query_workflows#/methods/query_workflows/args"]},
"group#66060f1fb7b4da0887097e5c4b457e242795f4f8d10c1416229fb97ac52829d0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"workflow_operation","ip":[20,980],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"66060f1fb7b4da0887097e5c4b457e242795f4f8d10c1416229fb97ac52829d0","st":[57,840,3],"unstructured":"yes","targets":["method_input:query_workflows#/methods/query_workflows/args/properties/workflow_id"]},
"group#faa8ab628118fdc36baa4b25f6868fa39db3ba39f498bcdc6381ac2a70cdf4fd":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"workflow_operation","ip":[20,980],"pii":[290,720]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"faa8ab628118fdc36baa4b25f6868fa39db3ba39f498bcdc6381ac2a70cdf4fd","st":[65,1000,2],"unstructured":"yes","targets":["method_result:query_workflows#/methods/query_workflows/returns"]},
"group#782f34910e19ed3c9299dba55ad2536ac2ed0e06902c4edf096fd7246f32a6b9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"code_schema","ip":[20,980],"pii":[230,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"782f34910e19ed3c9299dba55ad2536ac2ed0e06902c4edf096fd7246f32a6b9","st":[65,900,3],"unstructured":"unresolved","targets":["method_result:query_workflows#/methods/query_workflows/returns/$defs/WorkflowExecutionSummary"]},
"group#e86d48098a952a58f7041b55e2de89893bc923f1dcdda9a4cad3f3237c240a4d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"workflow_operation","ip":[50,960],"pii":[170,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e86d48098a952a58f7041b55e2de89893bc923f1dcdda9a4cad3f3237c240a4d","st":[65,970,3],"unstructured":"unresolved","targets":["method_result:query_workflows#/methods/query_workflows/returns/$defs/WorkflowSummary"]},
"group#a9acdee47982a767e37770d0286b6a1ddd63889cab99122ff6e5090069e8251f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"workflow_operation","ip":[30,970],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a9acdee47982a767e37770d0286b6a1ddd63889cab99122ff6e5090069e8251f","st":[66,770,3],"unstructured":"yes","targets":["method_result:query_workflows#/methods/query_workflows/returns/$defs/WorkflowSummary/properties/steps/items"]},
"group#9ffa2908c7435a2282b040a76107cbb4da5b3b6c79c807ac2ecc53e0566123a0":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"workflow_operation","ip":[40,970],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9ffa2908c7435a2282b040a76107cbb4da5b3b6c79c807ac2ecc53e0566123a0","st":[66,680,3],"unstructured":"yes","targets":["method_result:query_workflows#/methods/query_workflows/returns/$defs/WorkflowSummary/properties/triggers/items"]},
"group#4123501cd13707caaf95bfe083867af83f575967bb231b7501425dae36607483":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"workflow_operation","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"4123501cd13707caaf95bfe083867af83f575967bb231b7501425dae36607483","st":[8,980,3],"unstructured":"no","targets":["method_result:query_workflows#/methods/query_workflows/returns/properties/count"]},
"group#0861516085016c98118fb872d26b935d5e94d5be27c08f9e5f6f81aabbbef3f8":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"workflow_operation","ip":[20,990],"pii":[230,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0861516085016c98118fb872d26b935d5e94d5be27c08f9e5f6f81aabbbef3f8","st":[59,1000,2],"unstructured":"unresolved","targets":["method_result:query_workflows#/methods/query_workflows/returns/properties/executions/items"]},
"group#0e2e983d10baf1930e133433c4fc9ba024626666d409dfe8138824dea0b7b1fc":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"workflow_operation","ip":[80,930],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0e2e983d10baf1930e133433c4fc9ba024626666d409dfe8138824dea0b7b1fc","st":[3,970,3],"unstructured":"unresolved","targets":["method_result:query_workflows#/methods/query_workflows/returns/properties/workflows"]},
"group#9c84bf05c0b294ff09d200c9a1573799152a2f9c6e5fef432288dadb9a284bea":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"workflow_operation","ip":[20,980],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9c84bf05c0b294ff09d200c9a1573799152a2f9c6e5fef432288dadb9a284bea","st":[59,1000,2],"unstructured":"unresolved","targets":["method_result:query_workflows#/methods/query_workflows/returns/properties/workflows/items"]},
"group#18a7fcf3e62b35da818d6f86f4d240898228435896659974b38f8c2fa57ba2a1":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"workflow_operation","ip":[40,970],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"18a7fcf3e62b35da818d6f86f4d240898228435896659974b38f8c2fa57ba2a1","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:resume_workflow#/methods/resume_workflow/args"]},
"group#deeb9393bdd38c9bc76831efab4152eb531af96307f4bfb52973ef18e73b0012":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"workflow_operation","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"deeb9393bdd38c9bc76831efab4152eb531af96307f4bfb52973ef18e73b0012","st":[57,780,3],"unstructured":"yes","targets":["method_input:resume_workflow#/methods/resume_workflow/args/properties/execution_id"]},
"group#2e4bd13af6b85e711411e920972c211264b092f4dace49e3671c4fb529c453c7":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"workflow_operation","ip":[20,980],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2e4bd13af6b85e711411e920972c211264b092f4dace49e3671c4fb529c453c7","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:resume_workflow#/methods/resume_workflow/returns"]},
"group#daa253a4f7d101ee670372534717bfefb0a2e2fcd18d5f822c638845e03b95d9":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"workflow_operation","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"daa253a4f7d101ee670372534717bfefb0a2e2fcd18d5f822c638845e03b95d9","st":[57,860,3],"unstructured":"yes","targets":["method_result:resume_workflow#/methods/resume_workflow/returns/properties/execution_id"]},
"group#545b04cee99b66a93fbebcc47385ed6334ad9196c81bbf374bf47381adb168d7":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"workflow_operation","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"545b04cee99b66a93fbebcc47385ed6334ad9196c81bbf374bf47381adb168d7","st":[76,510,3],"unstructured":"no","targets":["method_result:resume_workflow#/methods/resume_workflow/returns/properties/revision"]},
"group#214094d290c052b358c3ce91d85fb309db430c8d2ba45cb2c0be02f7259f14a1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"workflow_operation","ip":[20,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"214094d290c052b358c3ce91d85fb309db430c8d2ba45cb2c0be02f7259f14a1","st":[64,960,1],"unstructured":"no","targets":["method_result:resume_workflow#/methods/resume_workflow/returns/properties/status"]},
"group#8b2cded5090faecc0d3493183835ab72d4cd116d67f421098fba6ad47531d5dc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"workflow_operation","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8b2cded5090faecc0d3493183835ab72d4cd116d67f421098fba6ad47531d5dc","st":[57,880,3],"unstructured":"yes","targets":["method_result:resume_workflow#/methods/resume_workflow/returns/properties/workflow_id"]},
"group#1ce2f60b07e94f75440cd624a8a9506bb545a3d96a1f3edba795a398ab46364d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"workflow_operation","ip":[80,930],"pii":[270,730]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1ce2f60b07e94f75440cd624a8a9506bb545a3d96a1f3edba795a398ab46364d","st":[65,1000,2],"unstructured":"yes","targets":["method_input:start_workflow#/methods/start_workflow/args"]},
"group#d5e570b34c8800701a5001caef3c1c6439b1a63ee6ab76b8c555a5c74d2624db":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"code_schema","ip":[90,910],"pii":[250,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d5e570b34c8800701a5001caef3c1c6439b1a63ee6ab76b8c555a5c74d2624db","st":[65,880,3],"unstructured":"yes","targets":["method_input:start_workflow#/methods/start_workflow/args/$defs/WorkflowExecutionParameters"]},
"group#57f6e7a927607de5478647797f82ad6dceb91f78a4b1673541c7a26b5348133b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"workflow_operation","ip":[30,970],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"57f6e7a927607de5478647797f82ad6dceb91f78a4b1673541c7a26b5348133b","st":[66,710,3],"unstructured":"yes","targets":["method_input:start_workflow#/methods/start_workflow/args/$defs/WorkflowExecutionParameters/properties/steps/items"]},
"group#c1279105d7986b909b812582c67c9579b19d88b1b7d686b2dbab91fb4e1478be":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"workflow_operation","ip":[90,910],"pii":[260,750]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c1279105d7986b909b812582c67c9579b19d88b1b7d686b2dbab91fb4e1478be","st":[59,1000,2],"unstructured":"yes","targets":["method_input:start_workflow#/methods/start_workflow/args/properties/params/anyOf/0"]},
"group#4c8f092ed1479df000e3f7ec257aca19dff009aae492fd39f39c64c165230ee5":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"workflow_operation","ip":[30,970],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4c8f092ed1479df000e3f7ec257aca19dff009aae492fd39f39c64c165230ee5","st":[40,1000,2],"unstructured":"no","targets":["method_input:start_workflow#/methods/start_workflow/args/properties/params/anyOf/1"]},
"group#43de21e4546ba5a2746cc8209f91f4bf50b7fc48f48699bc8b399c4ab9356fb6":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"workflow_operation","ip":[10,990],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"43de21e4546ba5a2746cc8209f91f4bf50b7fc48f48699bc8b399c4ab9356fb6","st":[65,1000,2],"unstructured":"yes","targets":["method_result:start_workflow#/methods/start_workflow/returns"]},
"group#4951e17cf9474e15e80c8cfb91dc2042968c104b4f7a8b851dcab08cfc64ebe2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"workflow_operation","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"4951e17cf9474e15e80c8cfb91dc2042968c104b4f7a8b851dcab08cfc64ebe2","st":[1,1000,3],"unstructured":"no","targets":["method_result:start_workflow#/methods/start_workflow/returns/properties/accepted"]},
"group#38190da96c1ecd3a8f778bde3fbbb715b4d5c350d6a9d91811c87fb831ce82f0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"workflow_operation","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"38190da96c1ecd3a8f778bde3fbbb715b4d5c350d6a9d91811c87fb831ce82f0","st":[68,770,3],"unstructured":"yes","targets":["method_result:start_workflow#/methods/start_workflow/returns/properties/accepted_at"]},
"group#6410e73dd8d5d340af8fe8f3ffa42e9e3e73f75113892c392a397607b38c89d6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"workflow_operation","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"6410e73dd8d5d340af8fe8f3ffa42e9e3e73f75113892c392a397607b38c89d6","st":[57,640,3],"unstructured":"yes","targets":["method_result:start_workflow#/methods/start_workflow/returns/properties/execution_id"]},
"group#afc90ee3e20242833b04dc19b6591e63a9f78511f93f09f12b51efa447d2fad5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"workflow_operation","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"afc90ee3e20242833b04dc19b6591e63a9f78511f93f09f12b51efa447d2fad5","st":[64,960,1],"unstructured":"no","targets":["method_result:start_workflow#/methods/start_workflow/returns/properties/status"]},
"group#4c57cdebe5ec7b09803837ffdafcd0cd0a50d27a964837250dd0a36afcb3de1b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"workflow_operation","ip":[10,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"4c57cdebe5ec7b09803837ffdafcd0cd0a50d27a964837250dd0a36afcb3de1b","st":[57,830,3],"unstructured":"yes","targets":["method_result:start_workflow#/methods/start_workflow/returns/properties/workflow_id"]}
}"####,
    }
}
// End source-owned Jev field context.
