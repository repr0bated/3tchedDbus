//! GB.Persona plugin — schemars-seeded, D-Bus-backed agent persona catalog.
//!
//! Projects the live agent-persona catalog from `op-agents` through the
//! `org.opdbus.v1.plugins` surface. The catalog is live, not mocked.

use super::plugin_scaffold_helpers::{AckOutput, method_decl_from_schemars_with_output};
use anyhow::Result;
use async_trait::async_trait;
use op_agents::builtin_agent_descriptors;
use op_state::{
    ApplyResult, Checkpoint, DiffMetadata, PluginCapabilities, StateAction, StateDiff, StatePlugin,
};
use op_state_store::{PluginSchema, SideEffect};
use serde::{Deserialize, Serialize};
use simd_json::OwnedValue as Value;

// =============================================================================
// PLUGIN ENTRY: identity and typed schema seed
// =============================================================================

const PLUGIN_NAME: &str = "persona";
const PLUGIN_VERSION: &str = "1.1.0";
const PLUGIN_CATEGORY: &str = "agents";
const PLUGIN_DESCRIPTION: &str =
    "Agent persona catalog — built-in agent types, names, descriptions, operations";
const PLUGIN_DISPLAY_NAME: &str = "GB.Persona";

/// A single agent persona.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "exp.agent.persona.persona.render@v1"))]
pub struct Persona {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_99","chunk_sha256":"1bf06a12b03a1a583b15912e99a98fbd27df36babd7d381ab04ab6da13ae6be1","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":620,"context":"identity_access","pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"f7564df680f9f253d7c6480c53b5dc6924b5af57ce82c4cbdde8638abeb9d701","st":[24,360,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Agent type identifier.
    #[schemars(
        description = "Agent type identifier",
        extend("x-oscal-subid" = "exp.agent.persona.agent-type.render@v1")
    )]
    pub agent_type: String,

    /* x-3tched-field-context: {"direct_pii":"yes","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_101","chunk_sha256":"d780d76404e8afc068bf26d6a7427d032af2a61e765d07acbb654d11f2e495e1","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":570,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"8b96a96aad2e9a0f69d3a0076699c4efb4aa7792d9b171864d2c63168facc868","st":[66,890,3],"unstructured":"yes","semantic_type_hint":"text"} */ /// Display name.
    #[schemars(
        description = "Display name",
        extend("x-oscal-subid" = "exp.agent.persona.name.render@v1")
    )]
    pub name: String,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"identity_access","ip":[30,970],"pii":[210,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"53f094e7c2048373ff0435952cc638c544f0865ad656000603958b63201ee8ae","st":[14,960,1],"unstructured":"yes","semantic_type_hint":"description"} */ /// Description of the persona.
    #[schemars(
        description = "Description of the persona",
        extend("x-oscal-subid" = "exp.agent.persona.description.render@v1")
    )]
    pub description: String,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"code_schema","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5186b5b67a2d103f1c6b2d3819482f3943e0b928253d6050eaeaacfa56faa972","st":[19,900,3],"unstructured":"unresolved","semantic_type_hint":"enum_discriminator"} */ /// Agent category: execution | persona | orchestration.
    #[schemars(
        description = "Agent category (execution, persona, orchestration)",
        extend("x-oscal-subid" = "exp.agent.persona.category.render@v1")
    )]
    pub category: String,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"code_schema","ip":[50,960],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"88e233840201d77713569ab964dd1d1613ddbdfefb427a37b7e34d29cec00d6b","st":[3,950,3],"unstructured":"yes","semantic_type_hint":"collection"} */ /// Supported operations.
    #[serde(default)]
    #[schemars(
        description = "Supported operations",
        extend("x-oscal-subid" = "exp.agent.persona.operations.render@v1")
    )]
    pub operations: Vec<String>,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"code_schema","ip":[60,950],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5721ec60de8ff8e86b4d5eeaba9aa1b91dc521d92b9d0f4ba1523ba9bb90ff8f","st":[3,940,3],"unstructured":"yes","semantic_type_hint":"collection"} */ /// Per-operation JSON Schemas (input + output).
    #[serde(default)]
    #[schemars(
        description = "Per-operation JSON Schemas",
        extend("x-oscal-subid" = "sch.agent.persona.operation-schemas.render@v1")
    )]
    pub operation_schemas: Vec<PersonaOperationSchema>,
}

/// JSON Schema contract for one agent operation.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.agent.persona.operation.schema@v1"))]
pub struct PersonaOperationSchema {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"code_schema","ip":[50,960],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"11d69a43c6beb5cb1f997a6973bc926b83df1a96271e8f5699bd3fbde9e5acc7","st":[66,370,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"code_schema","ip":[50,960],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"41aeb6ae0c823edb7528fba263c43e0985289be1bf720603bfb10b40407a7483","st":[14,960,1],"unstructured":"yes","semantic_type_hint":"description"} */ pub description: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"code_schema","ip":[90,910],"pii":[220,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"84c8d34704fe4d2e22117ed4d2fd25185f50ec8057bc13181e337895b220fd27","st":[65,480,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// JSON Schema for operation arguments.
    #[schemars(with = "serde_json::Value")]
    pub input_schema: serde_json::Value,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"code_schema","ip":[110,900],"pii":[180,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"333c3876fd8dd72b15f3c358003a348e7e9b680028bb5f7c38e7e19823f71d2e","st":[65,350,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// JSON Schema for operation results.
    #[schemars(with = "serde_json::Value")]
    pub output_schema: serde_json::Value,
}

/// Persona catalog live state.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.agent.plugin.persona.schema@v2"))]
#[schemars(extend("x-oscal-category" = "agents"))]
pub struct PersonaState {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"application_component","ip":[20,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"57a89e3ddd401a77b104a94d307c356be908bdc4e540d88a7a0bd1b107379af1","st":[64,960,1],"unstructured":"yes","semantic_type_hint":"status"} */ /// Current status.
    #[schemars(
        description = "Current status",
        extend("x-oscal-subid" = "obs.agent.persona.status.observe@v1")
    )]
    pub status: String,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"structural_metadata","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"edf4d3d71c11309b4d5eba6c2a5bed46d8089011309444e263b7549760900a70","st":[8,990,3],"unstructured":"no","semantic_type_hint":"count"} */ /// Number of personas in the catalog.
    #[schemars(
        description = "Number of personas in the catalog",
        extend("x-oscal-subid" = "obs.agent.persona.count.observe@v1")
    )]
    pub persona_count: usize,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"application_component","ip":[80,930],"pii":[260,740]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"dacb1841be3f62cee5892f62d1a4faf7cecf960a754491ed4b46e988ed29eee5","st":[3,980,3],"unstructured":"yes","semantic_type_hint":"collection"} */ /// Available personas.
    #[serde(default)]
    #[schemars(
        description = "Available personas",
        extend("x-oscal-subid" = "exp.agent.persona.catalog.render@v1")
    )]
    pub personas: Vec<Persona>,
}

// =============================================================================
// METHOD INPUT/OUTPUT TYPES
// =============================================================================

/// Input for GetIdentity method.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "obs.agent.persona.identity.get.input@v1"))]
pub struct GetIdentityInput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"identity_access","ip":[20,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b8d7bd4e40c8c405044ebf3782bc9c670b30e2db6ad5128db4de7ea2ba973dd3","st":[19,380,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Agent type to get identity for.
    pub agent_type: String,
}

/// Output for GetIdentity method.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "obs.agent.persona.identity.get.output@v1"))]
pub struct GetIdentityOutput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"identity_access","ip":[40,960],"pii":[450,570]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"1b2a02de344dbde2ff8132a4f6da4d5eb6f5ca2cf568e41ee193c92a156957ac","st":[65,950,3],"unstructured":"yes","semantic_type_hint":"structured_record"} */ /// The persona identity, if found.
    pub persona: Option<Persona>,
}

/// Input for SetIdentity method.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "mut.agent.persona.identity.set.input@v1"))]
pub struct SetIdentityInput {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_977a3746f2ab4b789b86d8eb_structured-v3_2","chunk_sha256":"4f3913cbcc77723a7c2393f8d129d45870e230a1f667cfa1b56750fabeef104f","source_sha256":"03b5f397d4b970a7ee33c7c1181f0d9384d24de9ee3cff091ce3aae7215f4364","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/ia/ia-4.md","version_id":"ver_977a3746f2ab4b789b86d8eb"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":780,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"013b85e2fc98fbf3561131284397166630372f40828ce3a0a2470090c6334d79","st":[19,460,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Agent type to set identity for.
    pub agent_type: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"identity_access","ip":[40,960],"pii":[630,540]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6cb5012428ca237618ba9e3bbd8237b55a241f05c3e1afdef5c2042668074e46","st":[66,900,3],"unstructured":"yes","semantic_type_hint":"text"} */ /// New name.
    pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"identity_access","ip":[40,960],"pii":[420,580]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d2c24327f448252e0885eeb403539f5a860a84caf890581e112cb75dd251fea3","st":[14,960,1],"unstructured":"yes","semantic_type_hint":"description"} */ /// New description (optional).
    #[serde(default)]
    pub description: Option<String>,
}

/// Input for Authenticate method.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "mut.agent.persona.authenticate.input@v1"))]
pub struct AuthenticateInput {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_35f5eb891275eba8d69849ee_structured-v2_2393","chunk_sha256":"580acf708bb076dfba8836232f4d6d7c1f4cf3be481fc699fccbad334c8e2f8e","source_sha256":"9ada1f640b91072b96ffed1fd469cbef62fab4a4b53817088c603c2a7111f6ff","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_35f5eb891275eba8d69849ee"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":960,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"5b6c3956d5f61d63c9140f2eddaff048a79b863258ee37e620dfb55b39622090","st":[19,520,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Agent type to authenticate.
    pub agent_type: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_5168","chunk_sha256":"48b8bc6b4fc316a132f1e8b4598c56f72fe36b3b29e5716bdd86a7c2a679be63","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"identity_access","pii":[640,590]},"rubric":"field-context-grounded-v3-shared","secret":"yes","semantic_role":"credential","source_fingerprint":"415a2ff42b7a34684264987bb63f677408a36fecd3880fd37279a98dfc780e0d","st":[35,950,3],"unstructured":"yes","semantic_type_hint":"map"} */ /// Credentials map.
    pub credentials: std::collections::HashMap<String, String>,
}

/// Output for Authenticate method.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "obs.agent.persona.authenticate.output@v1"))]
pub struct AuthenticateOutput {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_5198","chunk_sha256":"6a023629a57e31b3a1c1f75cb583d5f993b0d3d0417dab1ca60c3f4cdc11b4a0","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"outcome","source_fingerprint":"1943cb37a854cea6b71c3f126167abe858f9905be9cb354ea2c42bba03d4b7de","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// Whether authentication succeeded.
    pub authenticated: bool,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_5198","chunk_sha256":"6a023629a57e31b3a1c1f75cb583d5f993b0d3d0417dab1ca60c3f4cdc11b4a0","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"yes","semantic_role":"credential","source_fingerprint":"19c0c1c42be47df592a674140779f1776ea993267cc6b04dcaa2562a86707ff3","st":[10,1000,3],"unstructured":"yes","semantic_type_hint":"credential_token"} */ /// Auth token, if successful.
    #[serde(default)]
    pub token: Option<String>,
}

/// Input for Execute — run a catalog agent operation.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "mut.agent.persona.execute.input@v1"))]
pub struct ExecuteInput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":210,"context":"workflow_operation","ip":[10,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c32c064e473b8829ff084b2cc0eaae2328c5198de560eeaef7010168316ffbcb","st":[19,710,3],"unstructured":"yes","semantic_type_hint":"enum_discriminator"} */ /// Agent type from the catalog (e.g. rust-pro, memory).
    pub agent_type: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"ai_agent","evidence":[{"chunk_id":"chk_ver_e8e7ad253323db5b3b6d5249_structured-v3_3","chunk_sha256":"943cc430c0bb0c6ac7d22f3f0e175946a4217f5b47680ee43362428dea8a6fee","source_sha256":"318d7494e4cf7ec81d0648f7d229174c0df6985866cfb2032abdf37adad7bc24","source_uri":"https://raw.githubusercontent.com/oscal-compass/agentic-agile-authoring/bc0883cafab6067c25e05b65570c367a464c0e08/docs/architecture.md","version_id":"ver_e8e7ad253323db5b3b6d5249"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"action","source_fingerprint":"401d7b83d21fc050234d4741884f26ed73c349fdbeb54f47b9127848d335e6bb","st":[66,330,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Operation name advertised by that agent.
    pub operation: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"workflow_operation","ip":[40,970],"pii":[420,590]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"886014ef94bbc65048c97ce06e37e7ee57bc89854f8361c867061067def67123","st":[22,770,3],"unstructured":"yes","semantic_type_hint":"file_path"} */ /// Optional working path.
    #[serde(default)]
    pub path: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"arbitrary_content","ip":[50,950],"pii":[620,620]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"d6f9a0a9116390926bc2e0a4396fd2d9f69b05c4be9db4deb0ad3c018a8bdad6","st":[55,980,3],"unstructured":"yes","semantic_type_hint":"query"} */ /// Free-form query (persona agents).
    #[serde(default)]
    pub query: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"workflow_operation","ip":[80,930],"pii":[540,540]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7bf035f0162d9c2d1cfcb47a5fb5db4236e938b391d90b4ad0e7dd24b3738799","st":[35,560,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Operation arguments object.
    #[serde(default)]
    #[schemars(with = "serde_json::Value")]
    pub args: Option<serde_json::Value>,
}

/// Output for Execute.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "obs.agent.persona.execute.output@v1"))]
pub struct ExecuteOutput {
    pub success: bool,
    pub agent_type: String,
    pub operation: String,
    #[schemars(with = "serde_json::Value")]
    pub data: serde_json::Value,
    #[serde(default)]
    pub message: Option<String>,
    #[serde(default)]
    #[schemars(with = "serde_json::Value")]
    pub metadata: Option<serde_json::Value>,
}

// =============================================================================
// PLUGIN BODY: D-Bus-backed behavior only
// =============================================================================

pub struct PersonaPlugin;

impl Default for PersonaPlugin {
    fn default() -> Self {
        Self::new()
    }
}

impl PersonaPlugin {
    pub fn new() -> Self {
        Self
    }

    /// Enumerate the live persona catalog from the real agent implementations.
    fn live() -> PersonaState {
        let personas: Vec<Persona> = builtin_agent_descriptors()
            .into_iter()
            .map(|d| {
                let category = format!("{:?}", d.category).to_lowercase();
                let operation_schemas = d
                    .operations
                    .iter()
                    .map(|op| PersonaOperationSchema {
                        name: op.clone(),
                        description: format!("{}: {}", d.description, op),
                        input_schema: serde_json::to_value(
                            &super::cognitive_agents::catalog_agent_method(&d.agent_type, op)
                                .expect("agent has a cognitive method contract")
                                .declaration
                                .args,
                        )
                        .expect("input schema serializes"),
                        output_schema: serde_json::to_value(
                            &super::cognitive_agents::catalog_agent_method(&d.agent_type, op)
                                .expect("agent has a cognitive method contract")
                                .declaration
                                .returns,
                        )
                        .expect("output schema serializes"),
                    })
                    .collect();
                Persona {
                    agent_type: d.agent_type,
                    name: d.name,
                    description: d.description,
                    category,
                    operations: d.operations,
                    operation_schemas,
                }
            })
            .collect();
        PersonaState {
            status: "active".to_string(),
            persona_count: personas.len(),
            personas,
        }
    }
}

/// Dispatch persona plugin methods (catalog + execute).
pub async fn dispatch_persona_method(
    method: &str,
    args: &serde_json::Value,
) -> anyhow::Result<serde_json::Value> {
    match method {
        "get_identity" | "GetIdentity" => {
            let agent_type = args
                .get("agent_type")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let persona = PersonaPlugin::live()
                .personas
                .into_iter()
                .find(|p| p.agent_type == agent_type);
            Ok(serde_json::to_value(GetIdentityOutput { persona })?)
        }
        "set_identity" | "SetIdentity" => {
            anyhow::bail!("persona catalog is read-only (code-defined in op-agents)")
        }
        "list_triggers" => {
            let _: super::agent_triggers::ListTriggersInput = serde_json::from_value(args.clone())
                .map_err(|e| anyhow::anyhow!("invalid list_triggers args: {e}"))?;
            let documents = super::runtime_documents::runtime_documents().await?;
            Ok(serde_json::to_value(
                super::agent_triggers::list_triggers(&documents).await?,
            )?)
        }
        "set_trigger" => {
            let input: super::agent_triggers::SetTriggerInput =
                serde_json::from_value(args.clone())
                    .map_err(|e| anyhow::anyhow!("invalid set_trigger args: {e}"))?;
            let documents = super::runtime_documents::runtime_documents().await?;
            Ok(serde_json::to_value(
                super::agent_triggers::set_trigger(&documents, input).await?,
            )?)
        }
        "delete_trigger" => {
            let input: super::agent_triggers::DeleteTriggerInput =
                serde_json::from_value(args.clone())
                    .map_err(|e| anyhow::anyhow!("invalid delete_trigger args: {e}"))?;
            let documents = super::runtime_documents::runtime_documents().await?;
            Ok(serde_json::to_value(
                super::agent_triggers::delete_trigger(&documents, input).await?,
            )?)
        }
        "authenticate" | "Authenticate" => Ok(serde_json::to_value(AuthenticateOutput {
            authenticated: false,
            token: None,
        })?),
        "execute" | "Execute" => {
            let input: ExecuteInput = serde_json::from_value(args.clone())
                .map_err(|e| anyhow::anyhow!("invalid execute args: {e}"))?;
            let mut task = op_agents::AgentTask::new(&input.agent_type, &input.operation);
            if let Some(path) = &input.path {
                task = task.with_path(path);
            }
            let mut arg_obj = serde_json::Map::new();
            if let Some(serde_json::Value::Object(map)) = input.args.clone() {
                arg_obj.extend(map);
            }
            if let Some(query) = &input.query {
                arg_obj.insert("query".into(), serde_json::Value::String(query.clone()));
            }
            if !arg_obj.is_empty() {
                task = task.with_args(&serde_json::Value::Object(arg_obj).to_string());
            }

            let agent =
                op_agents::create_agent(&input.agent_type, format!("persona-{}", input.agent_type))
                    .map_err(anyhow::Error::msg)?;
            match agent.execute(task).await {
                Ok(result) => {
                    let data: serde_json::Value = serde_json::from_str(&result.data)
                        .unwrap_or_else(|_| serde_json::Value::String(result.data.clone()));
                    let metadata = serde_json::to_value(&result.metadata).ok();
                    Ok(serde_json::to_value(ExecuteOutput {
                        success: result.success,
                        agent_type: input.agent_type,
                        operation: result.operation,
                        data,
                        message: metadata
                            .as_ref()
                            .and_then(|m| m.get("message"))
                            .and_then(|v| v.as_str())
                            .map(str::to_string),
                        metadata,
                    })?)
                }
                Err(e) => Ok(serde_json::to_value(ExecuteOutput {
                    success: false,
                    agent_type: input.agent_type,
                    operation: input.operation,
                    data: serde_json::Value::Null,
                    message: Some(e),
                    metadata: None,
                })?),
            }
        }
        other => anyhow::bail!("unknown persona method: {other}"),
    }
}

#[async_trait]
impl StatePlugin for PersonaPlugin {
    fn name(&self) -> &str {
        PLUGIN_NAME
    }

    fn version(&self) -> &str {
        PLUGIN_VERSION
    }

    fn schema(&self) -> Option<PluginSchema> {
        Some(
            persona_schema()
                .subsidiary(|capability| matches!(capability, "persona.execute" | "persona.read")),
        )
    }

    async fn calculate_diff(&self, _current: &Value, _desired: &Value) -> Result<StateDiff> {
        Ok(StateDiff {
            plugin: PLUGIN_NAME.to_string(),
            actions: vec![StateAction::NoOp {
                resource: "personas".to_string(),
            }],
            metadata: DiffMetadata {
                timestamp: chrono::Utc::now().timestamp(),
                current_hash: String::new(),
                desired_hash: String::new(),
            },
        })
    }

    async fn apply_state(&self, diff: &StateDiff) -> Result<ApplyResult> {
        let mut errors = Vec::new();
        for action in &diff.actions {
            match action {
                StateAction::NoOp { .. } => {}
                other => errors.push(format!(
                    "persona catalog is code-defined (op-agents) and read-only; \
                     cannot apply {:?}",
                    other
                )),
            }
        }
        Ok(ApplyResult {
            success: errors.is_empty(),
            changes_applied: Vec::new(),
            errors,
            checkpoint: None,
        })
    }

    async fn verify_state(&self, desired: &Value) -> Result<bool> {
        let current = simd_json::serde::to_owned_value(Self::live())?;
        Ok(&current == desired)
    }

    async fn create_checkpoint(&self) -> Result<Checkpoint> {
        Ok(Checkpoint {
            id: uuid::Uuid::new_v4().to_string(),
            plugin: PLUGIN_NAME.to_string(),
            timestamp: chrono::Utc::now().timestamp(),
            state_snapshot: simd_json::serde::to_owned_value(Self::live())?,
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

// =============================================================================
// PLUGIN EXIT: publish the single PluginSchema contract
// =============================================================================

pub fn persona_schema() -> PluginSchema {
    let root = serde_json::to_value(schemars::schema_for!(PersonaState))
        .expect("schemars schema serializes to JSON");
    let mut schema = super::schemars_adapter::plugin_schema_from_json(
        PLUGIN_NAME,
        PLUGIN_VERSION,
        PLUGIN_DESCRIPTION,
        &root,
    );
    schema.category = PLUGIN_CATEGORY.to_string();
    schema.display_name = Some(PLUGIN_DISPLAY_NAME.to_string());

    // GetIdentity method
    schema.methods.insert(
        "get_identity".to_string(),
        method_decl_from_schemars_with_output::<GetIdentityInput, GetIdentityOutput>(
            "get_identity",
            SideEffect::Read,
            true,
            "persona.read",
            "obs.agent.persona.identity.get@v1",
        ),
    );

    // SetIdentity method
    schema.methods.insert(
        "set_identity".to_string(),
        method_decl_from_schemars_with_output::<SetIdentityInput, AckOutput>(
            "set_identity",
            SideEffect::Mutation,
            false,
            "persona.write",
            "mut.agent.persona.identity.set@v1",
        ),
    );

    // Authenticate method
    schema.methods.insert(
        "authenticate".to_string(),
        method_decl_from_schemars_with_output::<AuthenticateInput, AuthenticateOutput>(
            "authenticate",
            SideEffect::Mutation,
            false,
            "persona.write",
            "mut.agent.persona.authenticate@v1",
        ),
    );

    // Execute — run a catalog agent operation (schema-validated entrypoint)
    schema.methods.insert(
        "execute".to_string(),
        method_decl_from_schemars_with_output::<ExecuteInput, ExecuteOutput>(
            "execute",
            SideEffect::Mutation,
            false,
            "persona.execute",
            "mut.agent.persona.execute@v1",
        ),
    );

    // Event triggers (OD-63): durable, revisioned, sealed here.
    {
        use super::agent_triggers::{
            DeleteTriggerInput, DeleteTriggerOutput, ListTriggersInput, ListTriggersOutput,
            SetTriggerInput, SetTriggerOutput,
        };
        schema.methods.insert(
            "list_triggers".to_string(),
            method_decl_from_schemars_with_output::<ListTriggersInput, ListTriggersOutput>(
                "list_triggers",
                SideEffect::Read,
                true,
                "persona.read",
                "obs.agent.persona.triggers.list@v1",
            ),
        );
        schema.methods.insert(
            "set_trigger".to_string(),
            method_decl_from_schemars_with_output::<SetTriggerInput, SetTriggerOutput>(
                "set_trigger",
                SideEffect::Mutation,
                true,
                "persona.write",
                "mut.agent.persona.triggers.set@v1",
            ),
        );
        schema.methods.insert(
            "delete_trigger".to_string(),
            method_decl_from_schemars_with_output::<DeleteTriggerInput, DeleteTriggerOutput>(
                "delete_trigger",
                SideEffect::Mutation,
                true,
                "persona.write",
                "mut.agent.persona.triggers.delete@v1",
            ),
        );
    }

    schema.capabilities.insert(
        "persona.read".to_string(),
        op_state_store::CapabilityDecl {
            id: "persona.read".to_string(),
            description: "Grants: get_identity, list_triggers.".to_string(),
        },
    );
    schema.capabilities.insert(
        "persona.write".to_string(),
        op_state_store::CapabilityDecl {
            id: "persona.write".to_string(),
            description: "Grants: set_identity, authenticate, set_trigger, delete_trigger."
                .to_string(),
        },
    );
    schema.capabilities.insert(
        "persona.execute".to_string(),
        op_state_store::CapabilityDecl {
            id: "persona.execute".to_string(),
            description: "Grants: execute.".to_string(),
        },
    );

    schema
}

// Self-registration: the plugin registry discovers this via inventory
// (single source of the catalog; no central dispatch list).
inventory::submit! {
    crate::default_registry::PluginReg::new(PLUGIN_NAME, |_ctx| std::sync::Arc::new(PersonaPlugin::new()))
}

#[cfg(test)]
mod methods_tests {
    use super::*;
    use serde_json::json;

    #[tokio::test]
    async fn identity_lookup_and_execute_use_registered_persona_operations() {
        let identity = dispatch_persona_method("get_identity", &json!({"agent_type":"rust-pro"}))
            .await
            .unwrap();
        assert_eq!(identity["persona"]["agent_type"], "rust-pro");
        assert!(
            identity["persona"]["name"]
                .as_str()
                .unwrap()
                .contains("Rust")
        );
        assert!(
            identity["persona"]["operations"]
                .as_array()
                .unwrap()
                .iter()
                .any(|operation| operation == "check")
        );
        assert!(
            !identity["persona"]["operation_schemas"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        let expert =
            dispatch_persona_method("get_identity", &json!({"agent_type":"backend-architect"}))
                .await
                .unwrap();
        assert!(
            expert["persona"]["operations"]
                .as_array()
                .unwrap()
                .iter()
                .any(|operation| operation == "consult")
        );
        let query = "How should API design handle retries?";
        let executed = dispatch_persona_method(
            "execute",
            &json!({
                "agent_type":"backend-architect", "operation":"consult", "query":query
            }),
        )
        .await
        .unwrap();
        assert_eq!(executed["success"], false);
        assert_eq!(executed["agent_type"], "backend-architect");
        assert_eq!(executed["operation"], "consult");
        assert!(
            executed["message"]
                .as_str()
                .unwrap()
                .contains("authenticated")
        );
        let unknown =
            dispatch_persona_method("get_identity", &json!({"agent_type":"absent-persona"}))
                .await
                .unwrap();
        assert_eq!(unknown["persona"], serde_json::Value::Null);
        assert!(
            dispatch_persona_method(
                "execute",
                &json!({
                    "agent_type":"absent-persona", "operation":"consult", "query":query
                })
            )
            .await
            .is_err()
        );
    }
}

// Source-owned Jev field context. Candidate classifications require review.
inventory::submit! {
    op_blob::field_context::PluginFieldContexts {
        plugin_id: "persona",
        contract_sha256: "f34440cbe7c9ff8828f56073d6efc6545a2906569f54e6f171af17d42c5c7e96",
        annotations_json: r####"{
"group#f7564df680f9f253d7c6480c53b5dc6924b5af57ce82c4cbdde8638abeb9d701":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_99","chunk_sha256":"1bf06a12b03a1a583b15912e99a98fbd27df36babd7d381ab04ab6da13ae6be1","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":620,"context":"identity_access","pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"f7564df680f9f253d7c6480c53b5dc6924b5af57ce82c4cbdde8638abeb9d701","st":[24,360,3],"unstructured":"yes","targets":["method_result:get_identity#/methods/get_identity/returns/$defs/Persona/properties/agent_type","state#/fields/personas/field_type/array/object/agent_type"]},
"group#8b96a96aad2e9a0f69d3a0076699c4efb4aa7792d9b171864d2c63168facc868":{"direct_pii":"yes","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_101","chunk_sha256":"d780d76404e8afc068bf26d6a7427d032af2a61e765d07acbb654d11f2e495e1","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":570,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"8b96a96aad2e9a0f69d3a0076699c4efb4aa7792d9b171864d2c63168facc868","st":[66,890,3],"unstructured":"yes","targets":["method_result:get_identity#/methods/get_identity/returns/$defs/Persona/properties/name","state#/fields/personas/field_type/array/object/name"]},
"group#53f094e7c2048373ff0435952cc638c544f0865ad656000603958b63201ee8ae":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"identity_access","ip":[30,970],"pii":[210,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"53f094e7c2048373ff0435952cc638c544f0865ad656000603958b63201ee8ae","st":[14,960,1],"unstructured":"yes","targets":["method_result:get_identity#/methods/get_identity/returns/$defs/Persona/properties/description","state#/fields/personas/field_type/array/object/description"]},
"group#5186b5b67a2d103f1c6b2d3819482f3943e0b928253d6050eaeaacfa56faa972":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"code_schema","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5186b5b67a2d103f1c6b2d3819482f3943e0b928253d6050eaeaacfa56faa972","st":[19,900,3],"unstructured":"unresolved","targets":["method_result:get_identity#/methods/get_identity/returns/$defs/Persona/properties/category"]},
"group#88e233840201d77713569ab964dd1d1613ddbdfefb427a37b7e34d29cec00d6b":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"code_schema","ip":[50,960],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"88e233840201d77713569ab964dd1d1613ddbdfefb427a37b7e34d29cec00d6b","st":[3,950,3],"unstructured":"yes","targets":["method_result:get_identity#/methods/get_identity/returns/$defs/Persona/properties/operations","state#/fields/personas/field_type/array/object/operations"]},
"group#5721ec60de8ff8e86b4d5eeaba9aa1b91dc521d92b9d0f4ba1523ba9bb90ff8f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"code_schema","ip":[60,950],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5721ec60de8ff8e86b4d5eeaba9aa1b91dc521d92b9d0f4ba1523ba9bb90ff8f","st":[3,940,3],"unstructured":"yes","targets":["method_result:get_identity#/methods/get_identity/returns/$defs/Persona/properties/operation_schemas"]},
"group#11d69a43c6beb5cb1f997a6973bc926b83df1a96271e8f5699bd3fbde9e5acc7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"code_schema","ip":[50,960],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"11d69a43c6beb5cb1f997a6973bc926b83df1a96271e8f5699bd3fbde9e5acc7","st":[66,370,3],"unstructured":"yes","targets":["method_result:get_identity#/methods/get_identity/returns/$defs/PersonaOperationSchema/properties/name"]},
"group#41aeb6ae0c823edb7528fba263c43e0985289be1bf720603bfb10b40407a7483":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"code_schema","ip":[50,960],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"41aeb6ae0c823edb7528fba263c43e0985289be1bf720603bfb10b40407a7483","st":[14,960,1],"unstructured":"yes","targets":["method_result:get_identity#/methods/get_identity/returns/$defs/PersonaOperationSchema/properties/description"]},
"group#84c8d34704fe4d2e22117ed4d2fd25185f50ec8057bc13181e337895b220fd27":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"code_schema","ip":[90,910],"pii":[220,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"84c8d34704fe4d2e22117ed4d2fd25185f50ec8057bc13181e337895b220fd27","st":[65,480,3],"unstructured":"yes","targets":["method_result:get_identity#/methods/get_identity/returns/$defs/PersonaOperationSchema/properties/input_schema","state#/fields/personas/field_type/array/object/operation_schemas/field_type/array/object/input_schema"]},
"group#333c3876fd8dd72b15f3c358003a348e7e9b680028bb5f7c38e7e19823f71d2e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"code_schema","ip":[110,900],"pii":[180,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"333c3876fd8dd72b15f3c358003a348e7e9b680028bb5f7c38e7e19823f71d2e","st":[65,350,3],"unstructured":"yes","targets":["method_result:get_identity#/methods/get_identity/returns/$defs/PersonaOperationSchema/properties/output_schema","state#/fields/personas/field_type/array/object/operation_schemas/field_type/array/object/output_schema"]},
"group#57a89e3ddd401a77b104a94d307c356be908bdc4e540d88a7a0bd1b107379af1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"application_component","ip":[20,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"57a89e3ddd401a77b104a94d307c356be908bdc4e540d88a7a0bd1b107379af1","st":[64,960,1],"unstructured":"yes","targets":["state#/fields/status"]},
"group#edf4d3d71c11309b4d5eba6c2a5bed46d8089011309444e263b7549760900a70":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"structural_metadata","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"edf4d3d71c11309b4d5eba6c2a5bed46d8089011309444e263b7549760900a70","st":[8,990,3],"unstructured":"no","targets":["state#/fields/persona_count"]},
"group#dacb1841be3f62cee5892f62d1a4faf7cecf960a754491ed4b46e988ed29eee5":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"application_component","ip":[80,930],"pii":[260,740]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"dacb1841be3f62cee5892f62d1a4faf7cecf960a754491ed4b46e988ed29eee5","st":[3,980,3],"unstructured":"yes","targets":["state#/fields/personas"]},
"group#b8d7bd4e40c8c405044ebf3782bc9c670b30e2db6ad5128db4de7ea2ba973dd3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"identity_access","ip":[20,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b8d7bd4e40c8c405044ebf3782bc9c670b30e2db6ad5128db4de7ea2ba973dd3","st":[19,380,3],"unstructured":"yes","targets":["method_input:get_identity#/methods/get_identity/args/properties/agent_type"]},
"group#1b2a02de344dbde2ff8132a4f6da4d5eb6f5ca2cf568e41ee193c92a156957ac":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"identity_access","ip":[40,960],"pii":[450,570]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"1b2a02de344dbde2ff8132a4f6da4d5eb6f5ca2cf568e41ee193c92a156957ac","st":[65,950,3],"unstructured":"yes","targets":["method_result:get_identity#/methods/get_identity/returns/properties/persona"]},
"group#013b85e2fc98fbf3561131284397166630372f40828ce3a0a2470090c6334d79":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_977a3746f2ab4b789b86d8eb_structured-v3_2","chunk_sha256":"4f3913cbcc77723a7c2393f8d129d45870e230a1f667cfa1b56750fabeef104f","source_sha256":"03b5f397d4b970a7ee33c7c1181f0d9384d24de9ee3cff091ce3aae7215f4364","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/ia/ia-4.md","version_id":"ver_977a3746f2ab4b789b86d8eb"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":780,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"013b85e2fc98fbf3561131284397166630372f40828ce3a0a2470090c6334d79","st":[19,460,3],"unstructured":"yes","targets":["method_input:set_identity#/methods/set_identity/args/properties/agent_type"]},
"group#6cb5012428ca237618ba9e3bbd8237b55a241f05c3e1afdef5c2042668074e46":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"identity_access","ip":[40,960],"pii":[630,540]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6cb5012428ca237618ba9e3bbd8237b55a241f05c3e1afdef5c2042668074e46","st":[66,900,3],"unstructured":"yes","targets":["method_input:set_identity#/methods/set_identity/args/properties/name"]},
"group#d2c24327f448252e0885eeb403539f5a860a84caf890581e112cb75dd251fea3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"identity_access","ip":[40,960],"pii":[420,580]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d2c24327f448252e0885eeb403539f5a860a84caf890581e112cb75dd251fea3","st":[14,960,1],"unstructured":"yes","targets":["method_input:set_identity#/methods/set_identity/args/properties/description"]},
"group#5b6c3956d5f61d63c9140f2eddaff048a79b863258ee37e620dfb55b39622090":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_35f5eb891275eba8d69849ee_structured-v2_2393","chunk_sha256":"580acf708bb076dfba8836232f4d6d7c1f4cf3be481fc699fccbad334c8e2f8e","source_sha256":"9ada1f640b91072b96ffed1fd469cbef62fab4a4b53817088c603c2a7111f6ff","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_35f5eb891275eba8d69849ee"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":960,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"5b6c3956d5f61d63c9140f2eddaff048a79b863258ee37e620dfb55b39622090","st":[19,520,3],"unstructured":"yes","targets":["method_input:authenticate#/methods/authenticate/args/properties/agent_type"]},
"group#415a2ff42b7a34684264987bb63f677408a36fecd3880fd37279a98dfc780e0d":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_5168","chunk_sha256":"48b8bc6b4fc316a132f1e8b4598c56f72fe36b3b29e5716bdd86a7c2a679be63","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"identity_access","pii":[640,590]},"rubric":"field-context-grounded-v3-shared","secret":"yes","semantic_role":"credential","source_fingerprint":"415a2ff42b7a34684264987bb63f677408a36fecd3880fd37279a98dfc780e0d","st":[35,950,3],"unstructured":"yes","targets":["method_input:authenticate#/methods/authenticate/args/properties/credentials"]},
"group#1943cb37a854cea6b71c3f126167abe858f9905be9cb354ea2c42bba03d4b7de":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_5198","chunk_sha256":"6a023629a57e31b3a1c1f75cb583d5f993b0d3d0417dab1ca60c3f4cdc11b4a0","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"outcome","source_fingerprint":"1943cb37a854cea6b71c3f126167abe858f9905be9cb354ea2c42bba03d4b7de","st":[1,1000,3],"unstructured":"no","targets":["method_result:authenticate#/methods/authenticate/returns/properties/authenticated"]},
"group#19c0c1c42be47df592a674140779f1776ea993267cc6b04dcaa2562a86707ff3":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_5198","chunk_sha256":"6a023629a57e31b3a1c1f75cb583d5f993b0d3d0417dab1ca60c3f4cdc11b4a0","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"yes","semantic_role":"credential","source_fingerprint":"19c0c1c42be47df592a674140779f1776ea993267cc6b04dcaa2562a86707ff3","st":[10,1000,3],"unstructured":"yes","targets":["method_result:authenticate#/methods/authenticate/returns/properties/token"]},
"group#c32c064e473b8829ff084b2cc0eaae2328c5198de560eeaef7010168316ffbcb":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":210,"context":"workflow_operation","ip":[10,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c32c064e473b8829ff084b2cc0eaae2328c5198de560eeaef7010168316ffbcb","st":[19,710,3],"unstructured":"yes","targets":["method_input:execute#/methods/execute/args/properties/agent_type"]},
"group#401d7b83d21fc050234d4741884f26ed73c349fdbeb54f47b9127848d335e6bb":{"direct_pii":"no","domain":"ai_agent","evidence":[{"chunk_id":"chk_ver_e8e7ad253323db5b3b6d5249_structured-v3_3","chunk_sha256":"943cc430c0bb0c6ac7d22f3f0e175946a4217f5b47680ee43362428dea8a6fee","source_sha256":"318d7494e4cf7ec81d0648f7d229174c0df6985866cfb2032abdf37adad7bc24","source_uri":"https://raw.githubusercontent.com/oscal-compass/agentic-agile-authoring/bc0883cafab6067c25e05b65570c367a464c0e08/docs/architecture.md","version_id":"ver_e8e7ad253323db5b3b6d5249"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"action","source_fingerprint":"401d7b83d21fc050234d4741884f26ed73c349fdbeb54f47b9127848d335e6bb","st":[66,330,3],"unstructured":"yes","targets":["method_input:execute#/methods/execute/args/properties/operation"]},
"group#886014ef94bbc65048c97ce06e37e7ee57bc89854f8361c867061067def67123":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"workflow_operation","ip":[40,970],"pii":[420,590]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"886014ef94bbc65048c97ce06e37e7ee57bc89854f8361c867061067def67123","st":[22,770,3],"unstructured":"yes","targets":["method_input:execute#/methods/execute/args/properties/path"]},
"group#d6f9a0a9116390926bc2e0a4396fd2d9f69b05c4be9db4deb0ad3c018a8bdad6":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"arbitrary_content","ip":[50,950],"pii":[620,620]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"d6f9a0a9116390926bc2e0a4396fd2d9f69b05c4be9db4deb0ad3c018a8bdad6","st":[55,980,3],"unstructured":"yes","targets":["method_input:execute#/methods/execute/args/properties/query"]},
"group#7bf035f0162d9c2d1cfcb47a5fb5db4236e938b391d90b4ad0e7dd24b3738799":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"workflow_operation","ip":[80,930],"pii":[540,540]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7bf035f0162d9c2d1cfcb47a5fb5db4236e938b391d90b4ad0e7dd24b3738799","st":[35,560,3],"unstructured":"yes","targets":["method_input:execute#/methods/execute/args/properties/args"]},
"group#df215e2ba5b5d0efd60b1dc3105a9ec8c7c024bc11dfa9fabc318153835cf7df":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"application_component","ip":[50,960],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"df215e2ba5b5d0efd60b1dc3105a9ec8c7c024bc11dfa9fabc318153835cf7df","st":[65,540,3],"unstructured":"yes","targets":["state#/fields/personas/field_type/array"]},
"group#6b31464dd99e886e1d521920c0ca4d36cdb74d110feabe46e867253e832f58f4":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":270,"context":"application_component","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6b31464dd99e886e1d521920c0ca4d36cdb74d110feabe46e867253e832f58f4","st":[19,910,3],"unstructured":"yes","targets":["state#/fields/personas/field_type/array/object/category"]},
"group#46206c932aca8ed75348e5cbef530bfa4e0c3bef86aa7a264630e88453289166":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"code_schema","ip":[90,930],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"46206c932aca8ed75348e5cbef530bfa4e0c3bef86aa7a264630e88453289166","st":[3,980,3],"unstructured":"yes","targets":["state#/fields/personas/field_type/array/object/operation_schemas"]},
"group#a0c26ee118b7f62858a936257710c24c0fb53b4dbab8f1d5175aaf15064e6920":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"code_schema","ip":[60,950],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a0c26ee118b7f62858a936257710c24c0fb53b4dbab8f1d5175aaf15064e6920","st":[65,600,3],"unstructured":"yes","targets":["state#/fields/personas/field_type/array/object/operation_schemas/field_type/array"]},
"group#26310cfcdee5879d063aff95fda7cfac6c5ddbc743ccc9ad3f9793b2b028149e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"code_schema","ip":[40,970],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"26310cfcdee5879d063aff95fda7cfac6c5ddbc743ccc9ad3f9793b2b028149e","st":[14,960,1],"unstructured":"yes","targets":["state#/fields/personas/field_type/array/object/operation_schemas/field_type/array/object/description"]},
"group#2d84f5a01955c74c8f3dba93aabd80f271e8a9bae0ff5910e86d907883130e52":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"code_schema","ip":[40,970],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2d84f5a01955c74c8f3dba93aabd80f271e8a9bae0ff5910e86d907883130e52","st":[66,400,3],"unstructured":"yes","targets":["state#/fields/personas/field_type/array/object/operation_schemas/field_type/array/object/name"]},
"group#573ca9822f3c4f2d2760d7a71dbdddcfa7239cbf198f63faa1e856225f499012":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"workflow_operation","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"573ca9822f3c4f2d2760d7a71dbdddcfa7239cbf198f63faa1e856225f499012","st":[66,440,3],"unstructured":"yes","targets":["state#/fields/personas/field_type/array/object/operations/field_type/array"]},
"group#1c304afda7ca2ce833795f3c9d38fc77fc654d844468ef79c66e89f06735e114":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_5119","chunk_sha256":"65ecae594460921453e2ea33be2a97a5bdbdf9267eeaa6fd6351b4091ff574ae","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"identity_access","pii":[940,690]},"rubric":"field-context-grounded-v3-shared","secret":"yes","semantic_role":"unresolved","source_fingerprint":"1c304afda7ca2ce833795f3c9d38fc77fc654d844468ef79c66e89f06735e114","st":[65,1000,2],"unstructured":"yes","targets":["method_input:authenticate#/methods/authenticate/args"]},
"group#a5e360fb1e9bec0620bdbd139e3801fd959bf279ebf7181d2e837461146b7654":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_bf9e4a606076a9a6ab379d78_structured-v2_2795","chunk_sha256":"f37af1a0937fc3b591bdaa6a0227c0ec4b5a0350cc921cb5ec08cfb9dd748472","source_sha256":"a408708dcc11c864ebf98e8df9f64c07e0daf778e33f8bd71b40120da3db6a96","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_bf9e4a606076a9a6ab379d78"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"identity_access","pii":[750,580]},"rubric":"field-context-grounded-v3-shared","secret":"yes","semantic_role":"credential","source_fingerprint":"a5e360fb1e9bec0620bdbd139e3801fd959bf279ebf7181d2e837461146b7654","st":[10,820,3],"unstructured":"yes","targets":["method_input:authenticate#/methods/authenticate/args/properties/credentials/additionalProperties"]},
"group#d03ed19751a120e1c312fd7d6a8a136286274d65f7e3ee872ce490443aed8630":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"identity_access","ip":[10,990],"pii":[670,600]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d03ed19751a120e1c312fd7d6a8a136286274d65f7e3ee872ce490443aed8630","st":[65,1000,2],"unstructured":"yes","targets":["method_result:authenticate#/methods/authenticate/returns"]},
"group#e9aa79e1d8ae7ede874c72d6b3eac73db94f4ce267844aabb0fffef6c9b13ed6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"workflow_operation","ip":[30,970],"pii":[120,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e9aa79e1d8ae7ede874c72d6b3eac73db94f4ce267844aabb0fffef6c9b13ed6","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:delete_trigger#/methods/delete_trigger/args"]},
"group#8aab726fbad4431dc781662563dc7b5a4ab3d3c32344283ab7bc3c0f9c8c18dc":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"code_schema","ip":[20,980],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8aab726fbad4431dc781662563dc7b5a4ab3d3c32344283ab7bc3c0f9c8c18dc","st":[58,1000,2],"unstructured":"no","targets":["method_input:delete_trigger#/methods/delete_trigger/args/additionalProperties"]},
"group#201984fba90d98039e63ac812be5b320b8b7119397a4f9214591b190ec607417":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"workflow_operation","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"201984fba90d98039e63ac812be5b320b8b7119397a4f9214591b190ec607417","st":[76,840,3],"unstructured":"no","targets":["method_input:delete_trigger#/methods/delete_trigger/args/properties/expected_revision"]},
"group#bd475eaf097f0626f4ba83afa03ed8acae51d6b4bd302e395cc56c822c9b3bbf":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"workflow_operation","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bd475eaf097f0626f4ba83afa03ed8acae51d6b4bd302e395cc56c822c9b3bbf","st":[57,920,3],"unstructured":"yes","targets":["method_input:delete_trigger#/methods/delete_trigger/args/properties/trigger_id"]},
"group#539ae8c96ea2ff74c7936a1a1629c4645adb96355869f8a705583143bea32f5c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"code_schema","ip":[30,970],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"539ae8c96ea2ff74c7936a1a1629c4645adb96355869f8a705583143bea32f5c","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:delete_trigger#/methods/delete_trigger/returns"]},
"group#33d2d9ac91944417510975a57beb64fa65c74efd2acb403df262b07431607a17":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"code_schema","ip":[30,970],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"33d2d9ac91944417510975a57beb64fa65c74efd2acb403df262b07431607a17","st":[58,1000,2],"unstructured":"no","targets":["method_result:delete_trigger#/methods/delete_trigger/returns/additionalProperties"]},
"group#41a5f8455195daf3fc69de8fa3278d79e58a7010c230765a096007fd98e08483":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"workflow_operation","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"41a5f8455195daf3fc69de8fa3278d79e58a7010c230765a096007fd98e08483","st":[1,1000,3],"unstructured":"no","targets":["method_result:delete_trigger#/methods/delete_trigger/returns/properties/deleted"]},
"group#3b25d72bd09bfb8cd7a4dd074ddc23b81b8091e1f183319d6d8d76910f9f660e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"workflow_operation","ip":[10,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3b25d72bd09bfb8cd7a4dd074ddc23b81b8091e1f183319d6d8d76910f9f660e","st":[76,840,3],"unstructured":"no","targets":["method_result:delete_trigger#/methods/delete_trigger/returns/properties/revision"]},
"group#9461086ee6981b06c3447c97d701f4858eee47129e81b3491596a180275453ba":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"workflow_operation","ip":[40,960],"pii":[350,660]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9461086ee6981b06c3447c97d701f4858eee47129e81b3491596a180275453ba","st":[65,1000,2],"unstructured":"yes","targets":["method_input:execute#/methods/execute/args"]},
"group#1c91a5f924d05cc53920f4c5d098bc4ab7c96b759ae579b6ae5ef71a0d66ff25":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"workflow_operation","ip":[80,920],"pii":[380,620]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1c91a5f924d05cc53920f4c5d098bc4ab7c96b759ae579b6ae5ef71a0d66ff25","st":[65,1000,2],"unstructured":"yes","targets":["method_result:execute#/methods/execute/returns"]},
"group#0886718e76e2f48aa3c6cc19bc759de49619f83e751e1b6851382f2a6a0f0081":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"workflow_operation","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0886718e76e2f48aa3c6cc19bc759de49619f83e751e1b6851382f2a6a0f0081","st":[19,700,3],"unstructured":"yes","targets":["method_result:execute#/methods/execute/returns/properties/agent_type"]},
"group#b9605399f1a35992e8d251a7634aa95cc877a6cc369ee2f12e36658c83bb1f19":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"arbitrary_content","ip":[100,900],"pii":[400,610]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"b9605399f1a35992e8d251a7634aa95cc877a6cc369ee2f12e36658c83bb1f19","st":[6,990,3],"unstructured":"yes","targets":["method_result:execute#/methods/execute/returns/properties/data"]},
"group#eba817d9d164c3b15ab38d95dab3b13aaaad620c6cd1ae8febc01530a104719f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"workflow_operation","ip":[30,970],"pii":[320,680]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"eba817d9d164c3b15ab38d95dab3b13aaaad620c6cd1ae8febc01530a104719f","st":[66,640,3],"unstructured":"yes","targets":["method_result:execute#/methods/execute/returns/properties/message"]},
"group#94a9165c5d81439f02d9834cc97f76685f92edec5d684e2884cb501a5986ef98":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"structural_metadata","ip":[20,980],"pii":[310,700]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"94a9165c5d81439f02d9834cc97f76685f92edec5d684e2884cb501a5986ef98","st":[35,410,3],"unstructured":"yes","targets":["method_result:execute#/methods/execute/returns/properties/metadata"]},
"group#e200314f98e6b2112eb488609d360df7c6fffb95024f203c46773fe2141c5f04":{"direct_pii":"no","domain":"audit","evidence":[{"chunk_id":"chk_ver_e823fd303d024a79cf4c1bfb_structured-v3_350","chunk_sha256":"ccc411ab7f3ec54d5f14f51f3ef9f788a41a8681e93c7c27bd2c414b5ad3fe83","source_sha256":"fd68bad4c1fee98dd1b2511884b585fb1f14265d4c5693d0492a25dd66e73dde","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-171/rev3/json/NIST_SP800-171_rev3_catalog.json","version_id":"ver_e823fd303d024a79cf4c1bfb"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"action","source_fingerprint":"e200314f98e6b2112eb488609d360df7c6fffb95024f203c46773fe2141c5f04","st":[4,440,3],"unstructured":"yes","targets":["method_result:execute#/methods/execute/returns/properties/operation"]},
"group#cb07edb376599a0388a7ecc7ff69993e8c5f29b964e8459c856e8c2d38f05122":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"workflow_operation","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"cb07edb376599a0388a7ecc7ff69993e8c5f29b964e8459c856e8c2d38f05122","st":[1,990,3],"unstructured":"no","targets":["method_result:execute#/methods/execute/returns/properties/success"]},
"group#2c6e479f2a85e365fb96880a310541daf8d0d829d8dfb5bc07328b92626cf2e6":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"identity_access","ip":[20,980],"pii":[500,490]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2c6e479f2a85e365fb96880a310541daf8d0d829d8dfb5bc07328b92626cf2e6","st":[65,1000,2],"unstructured":"yes","targets":["method_input:get_identity#/methods/get_identity/args"]},
"group#a7770bb6feb64a3dc665eba94d5a3436e9d431aef4fb33cdce9e736b3045a010":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"identity_access","ip":[40,970],"pii":[250,750]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a7770bb6feb64a3dc665eba94d5a3436e9d431aef4fb33cdce9e736b3045a010","st":[65,1000,2],"unstructured":"yes","targets":["method_result:get_identity#/methods/get_identity/returns"]},
"group#c4e8c567794f16d24287b9a79e3176d878f8289c2d56c48ff27765ddcc578c17":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"code_schema","ip":[40,970],"pii":[170,810]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"c4e8c567794f16d24287b9a79e3176d878f8289c2d56c48ff27765ddcc578c17","st":[65,970,3],"unstructured":"yes","targets":["method_result:get_identity#/methods/get_identity/returns/$defs/Persona"]},
"group#30ea1d5e4fe218b4140eb83a01ee654e7cdd0a6a2bfdce9e022094074920aa20":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"code_schema","ip":[50,960],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"30ea1d5e4fe218b4140eb83a01ee654e7cdd0a6a2bfdce9e022094074920aa20","st":[59,1000,2],"unstructured":"yes","targets":["method_result:get_identity#/methods/get_identity/returns/$defs/Persona/properties/operation_schemas/items"]},
"group#53ec2166fd15dde5fd3aaf1580669cef38834ce79e48fab7b7b28531914a6455":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"workflow_operation","ip":[20,980],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"53ec2166fd15dde5fd3aaf1580669cef38834ce79e48fab7b7b28531914a6455","st":[4,490,3],"unstructured":"yes","targets":["method_result:get_identity#/methods/get_identity/returns/$defs/Persona/properties/operations/items"]},
"group#76d32775bf6c5049690cade615776d521cc00ef4fa59c16a586a87edb45dcb00":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"code_schema","ip":[30,970],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"76d32775bf6c5049690cade615776d521cc00ef4fa59c16a586a87edb45dcb00","st":[65,730,3],"unstructured":"yes","targets":["method_result:get_identity#/methods/get_identity/returns/$defs/PersonaOperationSchema"]},
"group#0b1eb843abae06417ea72ffec372827af16d0e2342ae92d760aa4006920ae51d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"identity_access","ip":[30,970],"pii":[180,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0b1eb843abae06417ea72ffec372827af16d0e2342ae92d760aa4006920ae51d","st":[59,1000,2],"unstructured":"unresolved","targets":["method_result:get_identity#/methods/get_identity/returns/properties/persona/anyOf/0"]},
"group#9131ecf08f8a53983273b057c79460486d9726d103969f64e16fb804bebf0d12":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"identity_access","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9131ecf08f8a53983273b057c79460486d9726d103969f64e16fb804bebf0d12","st":[40,1000,2],"unstructured":"no","targets":["method_result:get_identity#/methods/get_identity/returns/properties/persona/anyOf/1"]},
"group#f9d87c6b6201e5ab1a6faee97d24d443e6219f69414cddc487239c683f52b842":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"code_schema","ip":[40,970],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f9d87c6b6201e5ab1a6faee97d24d443e6219f69414cddc487239c683f52b842","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:list_triggers#/methods/list_triggers/args"]},
"group#bacfbb7eaa4068c0b22687ad6945f7ab8504da68934496d13d9471417a5b1dd6":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"code_schema","ip":[20,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bacfbb7eaa4068c0b22687ad6945f7ab8504da68934496d13d9471417a5b1dd6","st":[58,1000,2],"unstructured":"no","targets":["method_input:list_triggers#/methods/list_triggers/args/additionalProperties"]},
"group#e587f5a0f9677a62113d47472796defe51efa7ebd59734c1f105ca6ab74b219d":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"code_schema","ip":[30,970],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e587f5a0f9677a62113d47472796defe51efa7ebd59734c1f105ca6ab74b219d","st":[65,1000,2],"unstructured":"yes","targets":["method_result:list_triggers#/methods/list_triggers/returns"]},
"group#d733a84370f979522b68ca8135a1e7e1bdbd5ec85ddced16af6cf2618d9344b0":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"code_schema","ip":[40,960],"pii":[150,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d733a84370f979522b68ca8135a1e7e1bdbd5ec85ddced16af6cf2618d9344b0","st":[65,830,3],"unstructured":"yes","targets":["method_input:set_trigger#/methods/set_trigger/args/$defs/AgentTrigger","method_result:list_triggers#/methods/list_triggers/returns/$defs/AgentTrigger","method_result:set_trigger#/methods/set_trigger/returns/$defs/AgentTrigger"]},
"group#085128f6b0d5a59df9483ff98b59ac10c21963a54b9fcac33d79b4d0f70e062a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"code_schema","ip":[40,970],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"085128f6b0d5a59df9483ff98b59ac10c21963a54b9fcac33d79b4d0f70e062a","st":[58,1000,2],"unstructured":"no","targets":["method_input:set_trigger#/methods/set_trigger/args/$defs/AgentTrigger/additionalProperties","method_result:list_triggers#/methods/list_triggers/returns/$defs/AgentTrigger/additionalProperties","method_result:set_trigger#/methods/set_trigger/returns/$defs/AgentTrigger/additionalProperties"]},
"group#0dc803b2e7875dee280e84f0a9da561ba4164d617f318d16ba919739271fb2b7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_b31837cfa6a88670867edd5f_structured-v2_2634","chunk_sha256":"18ab5747cd102821ff2504946af6ac2e7c127b66df382eeb838782f22f600ec8","source_sha256":"2669049c8022811243fab135cc9e807212655386d040219b6d24c501d1573da9","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_b31837cfa6a88670867edd5f"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"identity_access","pii":[2380,400]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"0dc803b2e7875dee280e84f0a9da561ba4164d617f318d16ba919739271fb2b7","st":[60,990,3],"unstructured":"yes","targets":["method_input:set_trigger#/methods/set_trigger/args/$defs/AgentTrigger/properties/agent_session_id","method_result:list_triggers#/methods/list_triggers/returns/$defs/AgentTrigger/properties/agent_session_id","method_result:set_trigger#/methods/set_trigger/returns/$defs/AgentTrigger/properties/agent_session_id"]},
"group#175621e186fbb18d9a5b7e0e5b0ba83bdc84a8e72f1e28ff5b50662d49d22fc1":{"direct_pii":"no","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"identity_access","decisions":{"direct_pii":[910,2060],"linkable_pii":[910,2060]},"ip":[20,990],"pii":[60,950]},"rubric":"field-context-v5-semantic-choice","secret":"unresolved","semantic_role":"policy","source_fingerprint":"175621e186fbb18d9a5b7e0e5b0ba83bdc84a8e72f1e28ff5b50662d49d22fc1","st":[3,750,3],"unstructured":"yes","targets":["method_input:set_trigger#/methods/set_trigger/args/$defs/AgentTrigger/properties/allowed_methods","method_result:list_triggers#/methods/list_triggers/returns/$defs/AgentTrigger/properties/allowed_methods","method_result:set_trigger#/methods/set_trigger/returns/$defs/AgentTrigger/properties/allowed_methods"]},
"group#a0a3b1ccd9e5d13f564f6af2c7b1e6ca72fdb445bea9d8260901139e7b98bb63":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"identity_access","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a0a3b1ccd9e5d13f564f6af2c7b1e6ca72fdb445bea9d8260901139e7b98bb63","st":[57,320,3],"unstructured":"yes","targets":["method_input:set_trigger#/methods/set_trigger/args/$defs/AgentTrigger/properties/allowed_methods/items","method_result:list_triggers#/methods/list_triggers/returns/$defs/AgentTrigger/properties/allowed_methods/items","method_result:set_trigger#/methods/set_trigger/returns/$defs/AgentTrigger/properties/allowed_methods/items"]},
"group#867ae7263fe382c5c684b98b79dcb301000901e4149e9a5f59a08a9662595815":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"workflow_operation","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"867ae7263fe382c5c684b98b79dcb301000901e4149e9a5f59a08a9662595815","st":[1,1000,3],"unstructured":"no","targets":["method_input:set_trigger#/methods/set_trigger/args/$defs/AgentTrigger/properties/enabled","method_result:list_triggers#/methods/list_triggers/returns/$defs/AgentTrigger/properties/enabled","method_result:set_trigger#/methods/set_trigger/returns/$defs/AgentTrigger/properties/enabled"]},
"group#faeb702faec6a84caa019798fbf06f260f0c1a3777c47fbfe7963efff2f59d70":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"application_component","ip":[180,830],"pii":[170,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"faeb702faec6a84caa019798fbf06f260f0c1a3777c47fbfe7963efff2f59d70","st":[15,550,3],"unstructured":"yes","targets":["method_input:set_trigger#/methods/set_trigger/args/$defs/AgentTrigger/properties/instructions","method_result:list_triggers#/methods/list_triggers/returns/$defs/AgentTrigger/properties/instructions","method_result:set_trigger#/methods/set_trigger/returns/$defs/AgentTrigger/properties/instructions"]},
"group#5fc8115047132ed4eca2a9c0d3f0728177cae7115e1b4df59ba7cb7c4f30b5f0":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"workflow_operation","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5fc8115047132ed4eca2a9c0d3f0728177cae7115e1b4df59ba7cb7c4f30b5f0","st":[8,990,3],"unstructured":"no","targets":["method_input:set_trigger#/methods/set_trigger/args/$defs/AgentTrigger/properties/max_actions","method_result:list_triggers#/methods/list_triggers/returns/$defs/AgentTrigger/properties/max_actions","method_result:set_trigger#/methods/set_trigger/returns/$defs/AgentTrigger/properties/max_actions"]},
"group#61ff3ba330a06ad95633237e0b88849dae1c28ad7259b271474e338e573b9c6e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"workflow_operation","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"61ff3ba330a06ad95633237e0b88849dae1c28ad7259b271474e338e573b9c6e","st":[62,1000,3],"unstructured":"no","targets":["method_input:set_trigger#/methods/set_trigger/args/$defs/AgentTrigger/properties/max_payload_bytes","method_result:list_triggers#/methods/list_triggers/returns/$defs/AgentTrigger/properties/max_payload_bytes","method_result:set_trigger#/methods/set_trigger/returns/$defs/AgentTrigger/properties/max_payload_bytes"]},
"group#3caf63bc89b877c82566045c998a603d4c54455d6adf8731f6df18592d047c0b":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_1134","chunk_sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":510,"context":"workflow_operation"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"3caf63bc89b877c82566045c998a603d4c54455d6adf8731f6df18592d047c0b","st":[17,1000,3],"unstructured":"no","targets":["method_input:set_trigger#/methods/set_trigger/args/$defs/AgentTrigger/properties/timeout_ms","method_result:list_triggers#/methods/list_triggers/returns/$defs/AgentTrigger/properties/timeout_ms","method_result:set_trigger#/methods/set_trigger/returns/$defs/AgentTrigger/properties/timeout_ms"]},
"group#a55269d2d2e90000fa82089dfd5b21f2dc57a77c9a1510327a1bf54a3b08e8d4":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"workflow_operation","ip":[20,980],"pii":[140,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a55269d2d2e90000fa82089dfd5b21f2dc57a77c9a1510327a1bf54a3b08e8d4","st":[66,320,3],"unstructured":"yes","targets":["method_input:set_trigger#/methods/set_trigger/args/$defs/AgentTrigger/properties/topic_filter","method_result:list_triggers#/methods/list_triggers/returns/$defs/AgentTrigger/properties/topic_filter","method_result:set_trigger#/methods/set_trigger/returns/$defs/AgentTrigger/properties/topic_filter"]},
"group#122ba707ff06cbf667bb7a7a06dc342fdecce5a8fb688834b19cc7ef91e225a3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"structural_metadata","ip":[10,990],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"122ba707ff06cbf667bb7a7a06dc342fdecce5a8fb688834b19cc7ef91e225a3","st":[57,960,3],"unstructured":"unresolved","targets":["method_input:set_trigger#/methods/set_trigger/args/$defs/AgentTrigger/properties/trigger_id","method_result:list_triggers#/methods/list_triggers/returns/$defs/AgentTrigger/properties/trigger_id","method_result:set_trigger#/methods/set_trigger/returns/$defs/AgentTrigger/properties/trigger_id"]},
"group#472a59fe58add17eeaa815be6100a4234ace87bbe6b77d2578010614b4350843":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"code_schema","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"472a59fe58add17eeaa815be6100a4234ace87bbe6b77d2578010614b4350843","st":[58,1000,2],"unstructured":"no","targets":["method_result:list_triggers#/methods/list_triggers/returns/additionalProperties"]},
"group#45166d295d05670a2c80f05f253ac3f4b2c939a96eb41aa723177782c332411a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"structural_metadata","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"45166d295d05670a2c80f05f253ac3f4b2c939a96eb41aa723177782c332411a","st":[76,690,3],"unstructured":"no","targets":["method_result:list_triggers#/methods/list_triggers/returns/properties/revision"]},
"group#886c5e2e35ecceaed2685e6314a8d3d4c4be36e21f0b6ce9248fd236bc9bc823":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":270,"context":"workflow_operation","ip":[30,970],"pii":[440,570]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"886c5e2e35ecceaed2685e6314a8d3d4c4be36e21f0b6ce9248fd236bc9bc823","st":[3,990,3],"unstructured":"yes","targets":["method_result:list_triggers#/methods/list_triggers/returns/properties/triggers"]},
"group#6c4621c555f7dcb6fe22c40ae1b33bc603140327492f25459af5a93adb000c7f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":280,"context":"structural_metadata","ip":[20,980],"pii":[200,810]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6c4621c555f7dcb6fe22c40ae1b33bc603140327492f25459af5a93adb000c7f","st":[59,1000,2],"unstructured":"unresolved","targets":["method_result:list_triggers#/methods/list_triggers/returns/properties/triggers/items"]},
"group#72a85382798117856435024b284811832b8a0ebb847258d1854f8d43d7562738":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"identity_access","ip":[20,980],"pii":[930,620]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"72a85382798117856435024b284811832b8a0ebb847258d1854f8d43d7562738","st":[65,1000,2],"unstructured":"yes","targets":["method_input:set_identity#/methods/set_identity/args"]},
"group#3a7f088295b5bfbbf47e86097723a02b9c0d9c8059744f0aba906d5fd3475e64":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"code_schema","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3a7f088295b5bfbbf47e86097723a02b9c0d9c8059744f0aba906d5fd3475e64","st":[65,1000,2],"unstructured":"no","targets":["method_result:set_identity#/methods/set_identity/returns"]},
"group#4a6bdfcfb7eb43127809ef281dd53ce419fc21da14cf7de6469bd4f18063b1e0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":280,"context":"code_schema","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"4a6bdfcfb7eb43127809ef281dd53ce419fc21da14cf7de6469bd4f18063b1e0","st":[1,1000,3],"unstructured":"no","targets":["method_result:set_identity#/methods/set_identity/returns/properties/success"]},
"group#95f6ea7a5f0ab6881c3011c4779349d84a3a4763752373f0723bf7e0dc2c0125":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"code_schema","ip":[30,970],"pii":[290,720]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"95f6ea7a5f0ab6881c3011c4779349d84a3a4763752373f0723bf7e0dc2c0125","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:set_trigger#/methods/set_trigger/args"]},
"group#59fd962da86b5437bacc895077448052b1941e1f2e49f1f7ed5a0eb3434d147c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"code_schema","ip":[30,970],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"59fd962da86b5437bacc895077448052b1941e1f2e49f1f7ed5a0eb3434d147c","st":[58,1000,2],"unstructured":"no","targets":["method_input:set_trigger#/methods/set_trigger/args/additionalProperties"]},
"group#5b9b2641077b45e536387cd0c0483e4d12dc4636e9044946ea4549d0142b23e4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"structural_metadata","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5b9b2641077b45e536387cd0c0483e4d12dc4636e9044946ea4549d0142b23e4","st":[76,930,3],"unstructured":"no","targets":["method_input:set_trigger#/methods/set_trigger/args/properties/expected_revision"]},
"group#4de411c6ea8912e5eaf4e892c46c2e8aba91dca9063c5236f1fe8a6431fd6a58":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"workflow_operation","ip":[40,960],"pii":[220,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4de411c6ea8912e5eaf4e892c46c2e8aba91dca9063c5236f1fe8a6431fd6a58","st":[59,740,3],"unstructured":"unresolved","targets":["method_input:set_trigger#/methods/set_trigger/args/properties/trigger"]},
"group#1257c7144519f62932ae103d537e30adda56f25ce8385baf4effdea7fffcc6a0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"code_schema","ip":[20,980],"pii":[230,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1257c7144519f62932ae103d537e30adda56f25ce8385baf4effdea7fffcc6a0","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:set_trigger#/methods/set_trigger/returns"]},
"group#bc1b6ae72be430d675883d67d6c87eed290d4b0d4d9bd59e20ea002f91880b83":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"code_schema","ip":[20,980],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bc1b6ae72be430d675883d67d6c87eed290d4b0d4d9bd59e20ea002f91880b83","st":[58,1000,2],"unstructured":"no","targets":["method_result:set_trigger#/methods/set_trigger/returns/additionalProperties"]},
"group#cfca0cae723a10aefbebbd77fc383eb04acffd5c2f599a0bc03d07044c74a82e":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"structural_metadata","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"cfca0cae723a10aefbebbd77fc383eb04acffd5c2f599a0bc03d07044c74a82e","st":[1,1000,3],"unstructured":"no","targets":["method_result:set_trigger#/methods/set_trigger/returns/properties/created"]},
"group#287b153b774ef0ba49ed3c49f31308c6a6d2e1b04019d6dc4c4e99c6bd9b3ebc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"structural_metadata","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"287b153b774ef0ba49ed3c49f31308c6a6d2e1b04019d6dc4c4e99c6bd9b3ebc","st":[76,730,3],"unstructured":"no","targets":["method_result:set_trigger#/methods/set_trigger/returns/properties/revision"]},
"group#41511eeb3cea5c2b25c3b937608d8cf468cbc2019226103a53450563bb77542d":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"application_component","ip":[40,970],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"41511eeb3cea5c2b25c3b937608d8cf468cbc2019226103a53450563bb77542d","st":[59,500,3],"unstructured":"unresolved","targets":["method_result:set_trigger#/methods/set_trigger/returns/properties/trigger"]}
}"####,
    }
}
// End source-owned Jev field context.
