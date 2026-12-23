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
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_5dac9394893c4379dece2853_structured-v3_4","chunk_sha256":"704ceeeddb58cf17c289c8869f3ae44695006a1be9aba52e76b2c29bf7179f3e","source_sha256":"1109884e49675d900950c286b15b57812507d69210238344f0364c4b1b236f91","source_uri":"https://raw.githubusercontent.com/usnistgov/OSCAL/2b6c31a9c9f825d1c021689f4941df0d07458239/src/metaschema/oscal_ssp_metaschema.xml","version_id":"ver_5dac9394893c4379dece2853"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":940,"context":"workflow_operation"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"observed_state","source_fingerprint":"c58890549d269024ecc1e1d7766202245af89dff1f8b5a56f553f257bc927236","unstructured":"yes"} */ /// Operational status.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.workflows.status@v1"))]
    pub status: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"workflow_operation","ip":[110,900],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"18ad915dac649cb790fe5bbf0a94fb9f40a7618e0ecbe8f93bae21c71346d430","unstructured":"yes"} */ /// Declared workflow pipelines.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "exp.software.plugin.workflows.workflows@v1"))]
    pub workflows: serde_json::Value,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"workflow_operation","ip":[120,880],"pii":[220,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"1b3f61b3278459ef9e6e72e369dde0e0fab7370018fbe1aeb396e18281c7791a","unstructured":"yes"} */ /// Workflow scheduler configuration.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "sch.software.plugin.workflows.config@v1"))]
    pub config: serde_json::Value,
}

/// Input struct for StartWorkflow method.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct StartWorkflowInput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"workflow_operation","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"10380f267f7a41b3beb3d28a44e1b7d4eba05595cda1dae4a87f409d7a2e6a44","unstructured":"yes"} */ /// Workflow ID to start
    pub workflow_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"workflow_operation","ip":[90,910],"pii":[350,650]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8a56f04d5cbebc70c13252275c871f5481f494418726f5f3b7047f79ae01c2c8","unstructured":"yes"} */ /// Execution parameters require 1..=32 string steps in params.steps.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"workflow_operation","ip":[80,920],"pii":[220,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0e4dfaea7a7fbb827c5a5ba1fc520614c37900b5d0083a84b407d8f4d7c22958","unstructured":"yes"} */ #[schemars(length(min = 1, max = 32))]
    steps: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct QueryWorkflowsInput {
    pub workflow_id: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"workflow_operation","ip":[10,990],"pii":[100,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8b6cb6b4d9e788adfae4564f806cdcc78cc5ef11cf3b630c532263f9d6759b29","unstructured":"yes"} */ /// Retrieve one exact session-owned execution, including interrupted runs.
    pub execution_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct WorkflowSummary {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_2cce6fbde62d2997efd282ad_structured-v3_10","chunk_sha256":"022d39f4dfeaaa0c28d8a1726b401a0f87a0a86ff1812c91af25e69f8181768c","source_sha256":"4f9e277a177adbcca9527612ce450a33dc6096773fa229d413d801d196c61985","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_assessment-results_schema.json","version_id":"ver_2cce6fbde62d2997efd282ad"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"0d7dfff82f0130a63b279b6529ce78dc16692c0ad522819b88fa82c390ceef11","unstructured":"yes"} */ pub id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"workflow_operation","ip":[40,960],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"37d783bb32346308ac87a4a2cdb236d0bce1f1b2b938ea242613f16b9dae1d72","unstructured":"yes"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"workflow_operation","ip":[80,930],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6bb497a10d36d0e09334cd7b1511fffd1045de85f0a31bddc19d8c2ad3758b7b","unstructured":"yes"} */ pub steps: Vec<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"workflow_operation","ip":[40,960],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"34c20a7543520beb6aa43060b695f178b9946cd8c675e31b37299c135d26bfd4","unstructured":"yes"} */ pub triggers: Vec<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"workflow_operation","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"8612b6e7c6fafcdecfbdbfac72b0f05df92d2b0ce32e252c73e6174a1de9447f","unstructured":"yes"} */ pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct QueryWorkflowsOutput {
    pub workflows: Vec<WorkflowSummary>,
    pub count: usize,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"workflow_operation","ip":[50,950],"pii":[480,520]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d6fd9d4adc20df66ff2ec795ce67e4b0749681845cd8c476428e14a469890c53","unstructured":"yes"} */ /// Bounded execution history of the exact verified caller session. Progress
    /// is query-only; no workflow state watch is provided by this contract.
    pub executions: Vec<WorkflowExecutionSummary>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"workflow_operation","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ac1942a698cbaabd17edf44496105a36fb96358eee8e35c0ef61302cd2dd18cd","unstructured":"no"} */ /// History is bounded; a full page may omit older executions.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"workflow_operation","ip":[10,990],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"cde91874f829694617123f754c5e98718f3d0a7bf1d69b725c5f25fcc53a2bbc","unstructured":"yes"} */ pub execution_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"workflow_operation","ip":[10,990],"pii":[60,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"ae8037fdc5cd26743c046cee6ccd1d095b3020edf5982e03a46739ac48534805","unstructured":"yes"} */ pub workflow_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"workflow_operation","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"bfe2d27f013aa38b76b703ab328b2bb5b11c224d26a99490817fa594226cd189","unstructured":"unresolved"} */ pub status: WorkflowExecutionStatus,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"workflow_operation","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"268639b4635218ac52cff1c3840d62752a7fbe4c00bcd2d8df7cbdf0aa3e1c5f","unstructured":"no"} */ pub revision: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"workflow_operation","ip":[10,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"82d8957fdbbeb26c93f32a6bb10ed73aa834ebb6a4c45feafa288f2419a19163","unstructured":"yes"} */ pub accepted_at: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"workflow_operation","ip":[10,1000],"pii":[30,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"09b65da6bae6d08384fac243721ebd546981f0fd20cb8163ec0df9b133cf03f5","unstructured":"no"} */ pub completed_steps: usize,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"workflow_operation","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"65f721b89d0cabc58e5316673df61368a96390edca2e33f20a3e7de1f5f243d5","unstructured":"no"} */ /// The current backend request may already have caused effects.
    pub in_flight: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"workflow_operation","ip":[40,960],"pii":[360,650]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"745a9c2cc832e31a4da50596f12a6af3f3d7197272162dc00f8460db9145fdf3","unstructured":"yes"} */ pub reason: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"workflow_operation","decisions":{"direct_pii":[980,2450],"linkable_pii":[980,2450]},"ip":[10,990],"pii":[20,990]},"rubric":"field-context-v5-semantic-choice","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5cd9daec04e1d54e18529a9129fd0991a2e12a3240f21a28d454f413a0da9452","unstructured":"no"} */ /// Terminal episode is committed through the existing private SHM owner.
    /// False with no error means publication is pending or was not attempted.
    pub episode_committed: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"workflow_operation","ip":[60,940],"pii":[290,710]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"3a0fc0098ab2d902ca1d8bebd05c2f3e7d62f28c32348822444eb987977e4933","unstructured":"yes"} */ /// Publication failed; execution status still describes backend effects.
    pub episode_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct WorkflowTransitionOutput {
    pub execution_id: String,
    pub workflow_id: String,
    pub status: WorkflowExecutionStatus,
    pub revision: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"workflow_operation","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4306bc4a545b92150890cb32418d9e8b0a9dcff3aa6b259e464906c2789af678","unstructured":"no"} */ /// Pause/cancel takes effect after the dispatched step settles. It never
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"workflow_operation","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4ca0980bacfd7285082af60ed4d42e5393660df6b96739e4a574d2819f1a28bf","unstructured":"yes"} */ /// Workflow ID to pause
    pub workflow_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"workflow_operation","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ac87a6889f31c49aef4eb7e459a4217f4251528368e709a7a5f0c4d083d1265b","unstructured":"yes"} */ /// Required when this session has multiple active runs of the workflow.
    pub execution_id: Option<String>,
}

/// Input struct for ResumeWorkflow method.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ResumeWorkflowInput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"workflow_operation","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f48f48f4f1bc969c107dba1473f3d2c5c747f3ba946936acfa7faae9ea383db5","unstructured":"yes"} */ /// Workflow ID to resume
    pub workflow_id: String,
    pub execution_id: Option<String>,
}

/// Input struct for CancelWorkflow method.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct CancelWorkflowInput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"workflow_operation","ip":[0,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"07368cd3067289be9afa9953a012da7029d9f9d07f3d001f3b66f756c4f9113c","unstructured":"yes"} */ /// Workflow ID to cancel
    pub workflow_id: String,
    pub execution_id: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"workflow_operation","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"6e09727183414a05829bc73570484b740a31d10754ccfb4180474ebb8f84a0d1","unstructured":"no"} */ /// Force cancel even if running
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
"group#c58890549d269024ecc1e1d7766202245af89dff1f8b5a56f553f257bc927236":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_5dac9394893c4379dece2853_structured-v3_4","chunk_sha256":"704ceeeddb58cf17c289c8869f3ae44695006a1be9aba52e76b2c29bf7179f3e","source_sha256":"1109884e49675d900950c286b15b57812507d69210238344f0364c4b1b236f91","source_uri":"https://raw.githubusercontent.com/usnistgov/OSCAL/2b6c31a9c9f825d1c021689f4941df0d07458239/src/metaschema/oscal_ssp_metaschema.xml","version_id":"ver_5dac9394893c4379dece2853"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":940,"context":"workflow_operation"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"observed_state","source_fingerprint":"c58890549d269024ecc1e1d7766202245af89dff1f8b5a56f553f257bc927236","unstructured":"yes","targets":["state#/fields/status"]},
"group#18ad915dac649cb790fe5bbf0a94fb9f40a7618e0ecbe8f93bae21c71346d430":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"workflow_operation","ip":[110,900],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"18ad915dac649cb790fe5bbf0a94fb9f40a7618e0ecbe8f93bae21c71346d430","unstructured":"yes","targets":["state#/fields/workflows"]},
"group#1b3f61b3278459ef9e6e72e369dde0e0fab7370018fbe1aeb396e18281c7791a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"workflow_operation","ip":[120,880],"pii":[220,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"1b3f61b3278459ef9e6e72e369dde0e0fab7370018fbe1aeb396e18281c7791a","unstructured":"yes","targets":["state#/fields/config"]},
"group#10380f267f7a41b3beb3d28a44e1b7d4eba05595cda1dae4a87f409d7a2e6a44":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"workflow_operation","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"10380f267f7a41b3beb3d28a44e1b7d4eba05595cda1dae4a87f409d7a2e6a44","unstructured":"yes","targets":["method_input:start_workflow#/methods/start_workflow/args/properties/workflow_id"]},
"group#8a56f04d5cbebc70c13252275c871f5481f494418726f5f3b7047f79ae01c2c8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"workflow_operation","ip":[90,910],"pii":[350,650]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8a56f04d5cbebc70c13252275c871f5481f494418726f5f3b7047f79ae01c2c8","unstructured":"yes","targets":["method_input:start_workflow#/methods/start_workflow/args/properties/params"]},
"group#0e4dfaea7a7fbb827c5a5ba1fc520614c37900b5d0083a84b407d8f4d7c22958":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"workflow_operation","ip":[80,920],"pii":[220,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0e4dfaea7a7fbb827c5a5ba1fc520614c37900b5d0083a84b407d8f4d7c22958","unstructured":"yes","targets":["method_input:start_workflow#/methods/start_workflow/args/$defs/WorkflowExecutionParameters/properties/steps"]},
"group#8b6cb6b4d9e788adfae4564f806cdcc78cc5ef11cf3b630c532263f9d6759b29":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"workflow_operation","ip":[10,990],"pii":[100,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8b6cb6b4d9e788adfae4564f806cdcc78cc5ef11cf3b630c532263f9d6759b29","unstructured":"yes","targets":["method_input:query_workflows#/methods/query_workflows/args/properties/execution_id"]},
"group#0d7dfff82f0130a63b279b6529ce78dc16692c0ad522819b88fa82c390ceef11":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_2cce6fbde62d2997efd282ad_structured-v3_10","chunk_sha256":"022d39f4dfeaaa0c28d8a1726b401a0f87a0a86ff1812c91af25e69f8181768c","source_sha256":"4f9e277a177adbcca9527612ce450a33dc6096773fa229d413d801d196c61985","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_assessment-results_schema.json","version_id":"ver_2cce6fbde62d2997efd282ad"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"0d7dfff82f0130a63b279b6529ce78dc16692c0ad522819b88fa82c390ceef11","unstructured":"yes","targets":["method_result:query_workflows#/methods/query_workflows/returns/$defs/WorkflowSummary/properties/id"]},
"group#37d783bb32346308ac87a4a2cdb236d0bce1f1b2b938ea242613f16b9dae1d72":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"workflow_operation","ip":[40,960],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"37d783bb32346308ac87a4a2cdb236d0bce1f1b2b938ea242613f16b9dae1d72","unstructured":"yes","targets":["method_result:query_workflows#/methods/query_workflows/returns/$defs/WorkflowSummary/properties/name"]},
"group#6bb497a10d36d0e09334cd7b1511fffd1045de85f0a31bddc19d8c2ad3758b7b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"workflow_operation","ip":[80,930],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6bb497a10d36d0e09334cd7b1511fffd1045de85f0a31bddc19d8c2ad3758b7b","unstructured":"yes","targets":["method_result:query_workflows#/methods/query_workflows/returns/$defs/WorkflowSummary/properties/steps"]},
"group#34c20a7543520beb6aa43060b695f178b9946cd8c675e31b37299c135d26bfd4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"workflow_operation","ip":[40,960],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"34c20a7543520beb6aa43060b695f178b9946cd8c675e31b37299c135d26bfd4","unstructured":"yes","targets":["method_result:query_workflows#/methods/query_workflows/returns/$defs/WorkflowSummary/properties/triggers"]},
"group#8612b6e7c6fafcdecfbdbfac72b0f05df92d2b0ce32e252c73e6174a1de9447f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"workflow_operation","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"8612b6e7c6fafcdecfbdbfac72b0f05df92d2b0ce32e252c73e6174a1de9447f","unstructured":"yes","targets":["method_result:query_workflows#/methods/query_workflows/returns/$defs/WorkflowSummary/properties/status"]},
"group#d6fd9d4adc20df66ff2ec795ce67e4b0749681845cd8c476428e14a469890c53":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"workflow_operation","ip":[50,950],"pii":[480,520]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d6fd9d4adc20df66ff2ec795ce67e4b0749681845cd8c476428e14a469890c53","unstructured":"yes","targets":["method_result:query_workflows#/methods/query_workflows/returns/properties/executions"]},
"group#ac1942a698cbaabd17edf44496105a36fb96358eee8e35c0ef61302cd2dd18cd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"workflow_operation","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ac1942a698cbaabd17edf44496105a36fb96358eee8e35c0ef61302cd2dd18cd","unstructured":"no","targets":["method_result:query_workflows#/methods/query_workflows/returns/properties/executions_truncated"]},
"group#cde91874f829694617123f754c5e98718f3d0a7bf1d69b725c5f25fcc53a2bbc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"workflow_operation","ip":[10,990],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"cde91874f829694617123f754c5e98718f3d0a7bf1d69b725c5f25fcc53a2bbc","unstructured":"yes","targets":["method_result:query_workflows#/methods/query_workflows/returns/$defs/WorkflowExecutionSummary/properties/execution_id"]},
"group#ae8037fdc5cd26743c046cee6ccd1d095b3020edf5982e03a46739ac48534805":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"workflow_operation","ip":[10,990],"pii":[60,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"ae8037fdc5cd26743c046cee6ccd1d095b3020edf5982e03a46739ac48534805","unstructured":"yes","targets":["method_result:query_workflows#/methods/query_workflows/returns/$defs/WorkflowExecutionSummary/properties/workflow_id"]},
"group#bfe2d27f013aa38b76b703ab328b2bb5b11c224d26a99490817fa594226cd189":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"workflow_operation","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"bfe2d27f013aa38b76b703ab328b2bb5b11c224d26a99490817fa594226cd189","unstructured":"unresolved","targets":["method_result:query_workflows#/methods/query_workflows/returns/$defs/WorkflowExecutionSummary/properties/status"]},
"group#268639b4635218ac52cff1c3840d62752a7fbe4c00bcd2d8df7cbdf0aa3e1c5f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"workflow_operation","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"268639b4635218ac52cff1c3840d62752a7fbe4c00bcd2d8df7cbdf0aa3e1c5f","unstructured":"no","targets":["method_result:query_workflows#/methods/query_workflows/returns/$defs/WorkflowExecutionSummary/properties/revision"]},
"group#82d8957fdbbeb26c93f32a6bb10ed73aa834ebb6a4c45feafa288f2419a19163":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"workflow_operation","ip":[10,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"82d8957fdbbeb26c93f32a6bb10ed73aa834ebb6a4c45feafa288f2419a19163","unstructured":"yes","targets":["method_result:query_workflows#/methods/query_workflows/returns/$defs/WorkflowExecutionSummary/properties/accepted_at"]},
"group#09b65da6bae6d08384fac243721ebd546981f0fd20cb8163ec0df9b133cf03f5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"workflow_operation","ip":[10,1000],"pii":[30,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"09b65da6bae6d08384fac243721ebd546981f0fd20cb8163ec0df9b133cf03f5","unstructured":"no","targets":["method_result:query_workflows#/methods/query_workflows/returns/$defs/WorkflowExecutionSummary/properties/completed_steps"]},
"group#65f721b89d0cabc58e5316673df61368a96390edca2e33f20a3e7de1f5f243d5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"workflow_operation","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"65f721b89d0cabc58e5316673df61368a96390edca2e33f20a3e7de1f5f243d5","unstructured":"no","targets":["method_result:query_workflows#/methods/query_workflows/returns/$defs/WorkflowExecutionSummary/properties/in_flight"]},
"group#745a9c2cc832e31a4da50596f12a6af3f3d7197272162dc00f8460db9145fdf3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"workflow_operation","ip":[40,960],"pii":[360,650]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"745a9c2cc832e31a4da50596f12a6af3f3d7197272162dc00f8460db9145fdf3","unstructured":"yes","targets":["method_result:query_workflows#/methods/query_workflows/returns/$defs/WorkflowExecutionSummary/properties/reason"]},
"group#5cd9daec04e1d54e18529a9129fd0991a2e12a3240f21a28d454f413a0da9452":{"direct_pii":"no","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"workflow_operation","decisions":{"direct_pii":[980,2450],"linkable_pii":[980,2450]},"ip":[10,990],"pii":[20,990]},"rubric":"field-context-v5-semantic-choice","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5cd9daec04e1d54e18529a9129fd0991a2e12a3240f21a28d454f413a0da9452","unstructured":"no","targets":["method_result:query_workflows#/methods/query_workflows/returns/$defs/WorkflowExecutionSummary/properties/episode_committed"]},
"group#3a0fc0098ab2d902ca1d8bebd05c2f3e7d62f28c32348822444eb987977e4933":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"workflow_operation","ip":[60,940],"pii":[290,710]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"3a0fc0098ab2d902ca1d8bebd05c2f3e7d62f28c32348822444eb987977e4933","unstructured":"yes","targets":["method_result:query_workflows#/methods/query_workflows/returns/$defs/WorkflowExecutionSummary/properties/episode_error"]},
"group#4306bc4a545b92150890cb32418d9e8b0a9dcff3aa6b259e464906c2789af678":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"workflow_operation","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4306bc4a545b92150890cb32418d9e8b0a9dcff3aa6b259e464906c2789af678","unstructured":"no","targets":["method_result:cancel_workflow#/methods/cancel_workflow/returns/properties/in_flight","method_result:pause_workflow#/methods/pause_workflow/returns/properties/in_flight","method_result:resume_workflow#/methods/resume_workflow/returns/properties/in_flight"]},
"group#4ca0980bacfd7285082af60ed4d42e5393660df6b96739e4a574d2819f1a28bf":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"workflow_operation","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4ca0980bacfd7285082af60ed4d42e5393660df6b96739e4a574d2819f1a28bf","unstructured":"yes","targets":["method_input:pause_workflow#/methods/pause_workflow/args/properties/workflow_id"]},
"group#ac87a6889f31c49aef4eb7e459a4217f4251528368e709a7a5f0c4d083d1265b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"workflow_operation","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ac87a6889f31c49aef4eb7e459a4217f4251528368e709a7a5f0c4d083d1265b","unstructured":"yes","targets":["method_input:pause_workflow#/methods/pause_workflow/args/properties/execution_id"]},
"group#f48f48f4f1bc969c107dba1473f3d2c5c747f3ba946936acfa7faae9ea383db5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"workflow_operation","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f48f48f4f1bc969c107dba1473f3d2c5c747f3ba946936acfa7faae9ea383db5","unstructured":"yes","targets":["method_input:resume_workflow#/methods/resume_workflow/args/properties/workflow_id"]},
"group#07368cd3067289be9afa9953a012da7029d9f9d07f3d001f3b66f756c4f9113c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"workflow_operation","ip":[0,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"07368cd3067289be9afa9953a012da7029d9f9d07f3d001f3b66f756c4f9113c","unstructured":"yes","targets":["method_input:cancel_workflow#/methods/cancel_workflow/args/properties/workflow_id"]},
"group#6e09727183414a05829bc73570484b740a31d10754ccfb4180474ebb8f84a0d1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"workflow_operation","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"6e09727183414a05829bc73570484b740a31d10754ccfb4180474ebb8f84a0d1","unstructured":"no","targets":["method_input:cancel_workflow#/methods/cancel_workflow/args/properties/force"]},
"group#ea29d7faeca68983067765745d5a1e6c0860b7e8fa1f2c7878c5ff0bdf507288":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"workflow_operation","ip":[10,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ea29d7faeca68983067765745d5a1e6c0860b7e8fa1f2c7878c5ff0bdf507288","unstructured":"unresolved","targets":["method_input:cancel_workflow#/methods/cancel_workflow/args"]},
"group#975bbad5b0c5d79a8b20eec8c8f8c237d02125ca35e69a78102508db8fe108e4":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"workflow_operation","ip":[0,1000],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"975bbad5b0c5d79a8b20eec8c8f8c237d02125ca35e69a78102508db8fe108e4","unstructured":"yes","targets":["method_input:cancel_workflow#/methods/cancel_workflow/args/properties/execution_id"]},
"group#a2c5d9b867e81b4f58548b1ce90fc09b30ba6e746e88d26a2726b70676418adf":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"workflow_operation","ip":[10,990],"pii":[160,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a2c5d9b867e81b4f58548b1ce90fc09b30ba6e746e88d26a2726b70676418adf","unstructured":"yes","targets":["method_result:cancel_workflow#/methods/cancel_workflow/returns"]},
"group#f05f3cdc08cd684540373b06919e17bf9f62cd40b103ef3a96f11302d00dbc17":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"workflow_operation","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f05f3cdc08cd684540373b06919e17bf9f62cd40b103ef3a96f11302d00dbc17","unstructured":"unresolved","targets":["method_result:cancel_workflow#/methods/cancel_workflow/returns/$defs/WorkflowExecutionStatus","method_result:pause_workflow#/methods/pause_workflow/returns/$defs/WorkflowExecutionStatus","method_result:query_workflows#/methods/query_workflows/returns/$defs/WorkflowExecutionStatus","method_result:resume_workflow#/methods/resume_workflow/returns/$defs/WorkflowExecutionStatus","method_result:start_workflow#/methods/start_workflow/returns/$defs/WorkflowExecutionStatus"]},
"group#24f2ed44372f8b00ade542de25822b2be605c9b1cd94ffe7f4e2f72fac0bed5d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"workflow_operation","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"24f2ed44372f8b00ade542de25822b2be605c9b1cd94ffe7f4e2f72fac0bed5d","unstructured":"yes","targets":["method_result:cancel_workflow#/methods/cancel_workflow/returns/properties/execution_id"]},
"group#8b8920e078f16879f989124d6cfcb6f45d438e0b37cc8e99a0cf48358d7a9da2":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"workflow_operation","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8b8920e078f16879f989124d6cfcb6f45d438e0b37cc8e99a0cf48358d7a9da2","unstructured":"no","targets":["method_result:cancel_workflow#/methods/cancel_workflow/returns/properties/revision"]},
"group#2aaaee24e2e11aad9a1c471e1036beb1f2cc5c080dc8e8c3469f485f96fadd76":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"workflow_operation","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2aaaee24e2e11aad9a1c471e1036beb1f2cc5c080dc8e8c3469f485f96fadd76","unstructured":"no","targets":["method_result:cancel_workflow#/methods/cancel_workflow/returns/properties/status"]},
"group#a38e6b592fb3c54c514aa9e8d9b6c0601f6b381a19cd2cdfdb37a0fd2a725ecf":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"workflow_operation","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a38e6b592fb3c54c514aa9e8d9b6c0601f6b381a19cd2cdfdb37a0fd2a725ecf","unstructured":"yes","targets":["method_result:cancel_workflow#/methods/cancel_workflow/returns/properties/workflow_id"]},
"group#887a70e8a8f5963468f0aa1885de21816319a43b10a2cd9b35922e68ad8d1f3b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"workflow_operation","ip":[10,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"887a70e8a8f5963468f0aa1885de21816319a43b10a2cd9b35922e68ad8d1f3b","unstructured":"yes","targets":["method_input:pause_workflow#/methods/pause_workflow/args"]},
"group#230f15ca16b2e46e719bdca26daa57ed67e882ce0cf42c4c33aec938baff75ff":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"workflow_operation","ip":[20,980],"pii":[160,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"230f15ca16b2e46e719bdca26daa57ed67e882ce0cf42c4c33aec938baff75ff","unstructured":"yes","targets":["method_result:pause_workflow#/methods/pause_workflow/returns"]},
"group#a27fe97b100c720a048aca9526d5fcd187f019f2766a5942b4e2f8111770b448":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"workflow_operation","ip":[10,1000],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"a27fe97b100c720a048aca9526d5fcd187f019f2766a5942b4e2f8111770b448","unstructured":"yes","targets":["method_result:pause_workflow#/methods/pause_workflow/returns/properties/execution_id"]},
"group#a623d0b62431df48da8ba348eb756d029b89de250e6fd8ad34375ba02e4d7a37":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"workflow_operation","ip":[0,1000],"pii":[30,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a623d0b62431df48da8ba348eb756d029b89de250e6fd8ad34375ba02e4d7a37","unstructured":"no","targets":["method_result:pause_workflow#/methods/pause_workflow/returns/properties/revision"]},
"group#4db6912cb1ed4168fd5e200649ab862218c77e325c2e171316dc3eb86e74bd2f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"workflow_operation","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"4db6912cb1ed4168fd5e200649ab862218c77e325c2e171316dc3eb86e74bd2f","unstructured":"no","targets":["method_result:pause_workflow#/methods/pause_workflow/returns/properties/status"]},
"group#1f2c620484e4d497d77f71758456cb8dcb27b23e6f7aee6e185dd7bf8b9316ef":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"workflow_operation","ip":[20,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1f2c620484e4d497d77f71758456cb8dcb27b23e6f7aee6e185dd7bf8b9316ef","unstructured":"yes","targets":["method_result:pause_workflow#/methods/pause_workflow/returns/properties/workflow_id"]},
"group#70913b97ee86ff51a9b83377fb302faf5f8f11b654eaee5febec65636ab4eebd":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"workflow_operation","ip":[20,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"70913b97ee86ff51a9b83377fb302faf5f8f11b654eaee5febec65636ab4eebd","unstructured":"yes","targets":["method_input:query_workflows#/methods/query_workflows/args"]},
"group#d3f17e8b99ee4e48d500d4d76834075d2f277ff352da945489129aba3f8823e7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"workflow_operation","ip":[20,980],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d3f17e8b99ee4e48d500d4d76834075d2f277ff352da945489129aba3f8823e7","unstructured":"yes","targets":["method_input:query_workflows#/methods/query_workflows/args/properties/workflow_id"]},
"group#858a6a32adb4cf968d0fd5e80611322368ec09bc16ae7422f0665fa35e2848d7":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"workflow_operation","ip":[20,980],"pii":[290,720]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"858a6a32adb4cf968d0fd5e80611322368ec09bc16ae7422f0665fa35e2848d7","unstructured":"yes","targets":["method_result:query_workflows#/methods/query_workflows/returns"]},
"group#d14098e9000f38e27d3b09034d49a40d0b94191040e919e1fd8bf6fd58b9778f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"code_schema","ip":[20,980],"pii":[230,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d14098e9000f38e27d3b09034d49a40d0b94191040e919e1fd8bf6fd58b9778f","unstructured":"unresolved","targets":["method_result:query_workflows#/methods/query_workflows/returns/$defs/WorkflowExecutionSummary"]},
"group#0785996445c2903807e30dab466125771f0fdad6b78a6ddc51ef8d657e69d778":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"workflow_operation","ip":[50,960],"pii":[170,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0785996445c2903807e30dab466125771f0fdad6b78a6ddc51ef8d657e69d778","unstructured":"unresolved","targets":["method_result:query_workflows#/methods/query_workflows/returns/$defs/WorkflowSummary"]},
"group#5d17edc21e6620d67a6bca792791dcae82c50ef490197050a72adafe63dee0d4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"workflow_operation","ip":[30,970],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5d17edc21e6620d67a6bca792791dcae82c50ef490197050a72adafe63dee0d4","unstructured":"yes","targets":["method_result:query_workflows#/methods/query_workflows/returns/$defs/WorkflowSummary/properties/steps/items"]},
"group#049f342a2c0fd5b3abc52d20fa7c4295a6a4e2b81e5ef47968085ec7f715abac":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"workflow_operation","ip":[40,970],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"049f342a2c0fd5b3abc52d20fa7c4295a6a4e2b81e5ef47968085ec7f715abac","unstructured":"yes","targets":["method_result:query_workflows#/methods/query_workflows/returns/$defs/WorkflowSummary/properties/triggers/items"]},
"group#545db370a32726d2826397187a6b342bfb1cd94583445300d292aa18e18bd93c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"workflow_operation","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"545db370a32726d2826397187a6b342bfb1cd94583445300d292aa18e18bd93c","unstructured":"no","targets":["method_result:query_workflows#/methods/query_workflows/returns/properties/count"]},
"group#4bc91749fe539b1f792307bfd1352d8d4331003bad3a9319067025b9dfae0271":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"workflow_operation","ip":[20,990],"pii":[230,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4bc91749fe539b1f792307bfd1352d8d4331003bad3a9319067025b9dfae0271","unstructured":"unresolved","targets":["method_result:query_workflows#/methods/query_workflows/returns/properties/executions/items"]},
"group#c8a922ab9152f1f0e74b681b1311fab9194f8763c918697aff9e4ef57bb6ad6d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"workflow_operation","ip":[80,930],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c8a922ab9152f1f0e74b681b1311fab9194f8763c918697aff9e4ef57bb6ad6d","unstructured":"unresolved","targets":["method_result:query_workflows#/methods/query_workflows/returns/properties/workflows"]},
"group#a7a20782f4a6cc4465ad85aca1fc88152cf59f196514c0c8baf50131e2810e5a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"workflow_operation","ip":[20,980],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a7a20782f4a6cc4465ad85aca1fc88152cf59f196514c0c8baf50131e2810e5a","unstructured":"unresolved","targets":["method_result:query_workflows#/methods/query_workflows/returns/properties/workflows/items"]},
"group#368f5feaff986bc7c7868676fb9fbe091eb9734bfc741a7b1256328f09a06b10":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"workflow_operation","ip":[40,970],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"368f5feaff986bc7c7868676fb9fbe091eb9734bfc741a7b1256328f09a06b10","unstructured":"unresolved","targets":["method_input:resume_workflow#/methods/resume_workflow/args"]},
"group#f5005fd8eaa8c185e01dbc5703ab3bf7d75aaaddf323ebd318629c45bf650c36":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"workflow_operation","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f5005fd8eaa8c185e01dbc5703ab3bf7d75aaaddf323ebd318629c45bf650c36","unstructured":"yes","targets":["method_input:resume_workflow#/methods/resume_workflow/args/properties/execution_id"]},
"group#26c473f48a55c5608a88a28a590594ccde5c44c3dec76e6dbdd82b2b90f811be":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"workflow_operation","ip":[20,980],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"26c473f48a55c5608a88a28a590594ccde5c44c3dec76e6dbdd82b2b90f811be","unstructured":"unresolved","targets":["method_result:resume_workflow#/methods/resume_workflow/returns"]},
"group#a44d87076555a00f62a8dcacbe2f7f8e1d98d8b336113666805dad9d6b836ed9":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"workflow_operation","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a44d87076555a00f62a8dcacbe2f7f8e1d98d8b336113666805dad9d6b836ed9","unstructured":"yes","targets":["method_result:resume_workflow#/methods/resume_workflow/returns/properties/execution_id"]},
"group#6b69ff9ef775939a21006ef09fc48c8bcbbf356db39938effe20a29684c23c34":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"workflow_operation","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6b69ff9ef775939a21006ef09fc48c8bcbbf356db39938effe20a29684c23c34","unstructured":"no","targets":["method_result:resume_workflow#/methods/resume_workflow/returns/properties/revision"]},
"group#df969e942032027bc034f99204a59a6e9033e4b01d15943a73277307bbf473c5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"workflow_operation","ip":[20,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"df969e942032027bc034f99204a59a6e9033e4b01d15943a73277307bbf473c5","unstructured":"no","targets":["method_result:resume_workflow#/methods/resume_workflow/returns/properties/status"]},
"group#a85fb5bfd945dd1272e286aa863f30128ab9122b90cf036586c66fa2631b5dcb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"workflow_operation","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a85fb5bfd945dd1272e286aa863f30128ab9122b90cf036586c66fa2631b5dcb","unstructured":"yes","targets":["method_result:resume_workflow#/methods/resume_workflow/returns/properties/workflow_id"]},
"group#a620ffa462915665af0733f22d21d9814a9f35463a8a5ef73b6aabe638066dcd":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"workflow_operation","ip":[80,930],"pii":[270,730]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a620ffa462915665af0733f22d21d9814a9f35463a8a5ef73b6aabe638066dcd","unstructured":"yes","targets":["method_input:start_workflow#/methods/start_workflow/args"]},
"group#986e0f18be9d7f7127fcdf6972ee79252db161f4e689ccb99d50fbe23a84f228":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"code_schema","ip":[90,910],"pii":[250,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"986e0f18be9d7f7127fcdf6972ee79252db161f4e689ccb99d50fbe23a84f228","unstructured":"yes","targets":["method_input:start_workflow#/methods/start_workflow/args/$defs/WorkflowExecutionParameters"]},
"group#aca96e93a98f3a8e39963500ae9b1a077e1768227e0720888d2c187484023f0e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"workflow_operation","ip":[30,970],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"aca96e93a98f3a8e39963500ae9b1a077e1768227e0720888d2c187484023f0e","unstructured":"yes","targets":["method_input:start_workflow#/methods/start_workflow/args/$defs/WorkflowExecutionParameters/properties/steps/items"]},
"group#0ca3fd5e2f9a5046044182c3e84f5ec7dd635d886aa2729391a2c0cfa9d46890":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"workflow_operation","ip":[90,910],"pii":[260,750]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0ca3fd5e2f9a5046044182c3e84f5ec7dd635d886aa2729391a2c0cfa9d46890","unstructured":"yes","targets":["method_input:start_workflow#/methods/start_workflow/args/properties/params/anyOf/0"]},
"group#accf08243604eed9186814157531d2a930eeafc5ffe26566fd51931fa1cd9488":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"workflow_operation","ip":[30,970],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"accf08243604eed9186814157531d2a930eeafc5ffe26566fd51931fa1cd9488","unstructured":"no","targets":["method_input:start_workflow#/methods/start_workflow/args/properties/params/anyOf/1"]},
"group#ba190b5c14ef5d3f0c9dc829db4b55874d8daa526c2e6abe6fb26bb3d1316ec0":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"workflow_operation","ip":[10,990],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ba190b5c14ef5d3f0c9dc829db4b55874d8daa526c2e6abe6fb26bb3d1316ec0","unstructured":"yes","targets":["method_result:start_workflow#/methods/start_workflow/returns"]},
"group#490e1100de06ccd11d746d518e66fbabc8065ac50e2c3071b5ad5a679708a1b1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"workflow_operation","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"490e1100de06ccd11d746d518e66fbabc8065ac50e2c3071b5ad5a679708a1b1","unstructured":"no","targets":["method_result:start_workflow#/methods/start_workflow/returns/properties/accepted"]},
"group#b4a76bce15f6c3a5cd02eba74859ac4bc8bdf25e3380892491d1f63982ca0ec6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"workflow_operation","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"b4a76bce15f6c3a5cd02eba74859ac4bc8bdf25e3380892491d1f63982ca0ec6","unstructured":"yes","targets":["method_result:start_workflow#/methods/start_workflow/returns/properties/accepted_at"]},
"group#4cfdf9ee924ec47f1c6a4f4f4a627870868b6e74c6887772f4a6a6281ad26e73":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"workflow_operation","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"4cfdf9ee924ec47f1c6a4f4f4a627870868b6e74c6887772f4a6a6281ad26e73","unstructured":"yes","targets":["method_result:start_workflow#/methods/start_workflow/returns/properties/execution_id"]},
"group#4e5dd8e5d26a28370c1099b7764504b00c5fca269fcb0d30d596217bf4356c57":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"workflow_operation","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"4e5dd8e5d26a28370c1099b7764504b00c5fca269fcb0d30d596217bf4356c57","unstructured":"no","targets":["method_result:start_workflow#/methods/start_workflow/returns/properties/status"]},
"group#d6b3a31e7b96ec7350673074d8ed501c275ad5af134b95691580f32eb0232bea":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"workflow_operation","ip":[10,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"d6b3a31e7b96ec7350673074d8ed501c275ad5af134b95691580f32eb0232bea","unstructured":"yes","targets":["method_result:start_workflow#/methods/start_workflow/returns/properties/workflow_id"]}
}"####,
    }
}
// End source-owned Jev field context.
