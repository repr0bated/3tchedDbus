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
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_99","chunk_sha256":"1bf06a12b03a1a583b15912e99a98fbd27df36babd7d381ab04ab6da13ae6be1","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":620,"context":"identity_access","pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"92e479cc8526135ddc013a49eae762be99e18ad7f20135a4782399f21860d4b1","st":[24,360,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Agent type identifier.
    #[schemars(
        description = "Agent type identifier",
        extend("x-oscal-subid" = "exp.agent.persona.agent-type.render@v1")
    )]
    pub agent_type: String,

    /* x-3tched-field-context: {"direct_pii":"yes","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_101","chunk_sha256":"d780d76404e8afc068bf26d6a7427d032af2a61e765d07acbb654d11f2e495e1","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":570,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"6cbdc0fa5a1266ed41e7c3028f733339e5e31ee43aed9a183544a1e5c113a835","st":[66,890,3],"unstructured":"yes","semantic_type_hint":"text"} */ /// Display name.
    #[schemars(
        description = "Display name",
        extend("x-oscal-subid" = "exp.agent.persona.name.render@v1")
    )]
    pub name: String,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"identity_access","ip":[30,970],"pii":[210,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"324d90cf65286501e4d5b3a3133a997e290ac30acfaabc4de5c2d3869acb51d0","st":[14,960,1],"unstructured":"yes","semantic_type_hint":"description"} */ /// Description of the persona.
    #[schemars(
        description = "Description of the persona",
        extend("x-oscal-subid" = "exp.agent.persona.description.render@v1")
    )]
    pub description: String,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"code_schema","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"36c3814508ffb14d8760ce9cdc576b7b218cc823409df02628a60698f9cd63d9","st":[19,900,3],"unstructured":"unresolved","semantic_type_hint":"enum_discriminator"} */ /// Agent category: execution | persona | orchestration.
    #[schemars(
        description = "Agent category (execution, persona, orchestration)",
        extend("x-oscal-subid" = "exp.agent.persona.category.render@v1")
    )]
    pub category: String,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"code_schema","ip":[50,960],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"70e8b90f48e6e59d39e79b0944fcb4b3b4b04613b7a0c60236333a5d8599bdf6","st":[3,950,3],"unstructured":"yes","semantic_type_hint":"collection"} */ /// Supported operations.
    #[serde(default)]
    #[schemars(
        description = "Supported operations",
        extend("x-oscal-subid" = "exp.agent.persona.operations.render@v1")
    )]
    pub operations: Vec<String>,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"code_schema","ip":[60,950],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3c97f5c3eb1a57a80090e96bb0cf22967c33e23fb293a74500d19a411960b1af","st":[3,940,3],"unstructured":"yes","semantic_type_hint":"collection"} */ /// Per-operation JSON Schemas (input + output).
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"code_schema","ip":[50,960],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"948f2586e6bbdc690874ca42c0b73c9dfce6f5ea57718d3654488b840a6b0443","st":[66,370,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"code_schema","ip":[50,960],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"38ff25abf06b73f5ffdf899c10370d6f9b970a994a0abef453d1c5fe7d45a1b5","st":[14,960,1],"unstructured":"yes","semantic_type_hint":"description"} */ pub description: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"code_schema","ip":[90,910],"pii":[220,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"feb3dbb6b07fa6efb33b6a98b56d9063810d1b23e9a43267412da0fda61497b6","st":[65,480,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// JSON Schema for operation arguments.
    #[schemars(with = "serde_json::Value")]
    pub input_schema: serde_json::Value,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"code_schema","ip":[110,900],"pii":[180,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"aed3788f873ba8031471b118f675de0c87701635d3b2a84c68c7bee3d3217352","st":[65,350,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// JSON Schema for operation results.
    #[schemars(with = "serde_json::Value")]
    pub output_schema: serde_json::Value,
}

/// Persona catalog live state.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.agent.plugin.persona.schema@v2"))]
#[schemars(extend("x-oscal-category" = "agents"))]
pub struct PersonaState {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"application_component","ip":[20,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"c041c3f70db8a34bfa4e1dc4d651ce5748f4dbc5cf30b11e77fc64c0122a8125","st":[64,960,1],"unstructured":"yes","semantic_type_hint":"status"} */ /// Current status.
    #[schemars(
        description = "Current status",
        extend("x-oscal-subid" = "obs.agent.persona.status.observe@v1")
    )]
    pub status: String,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"structural_metadata","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"de4d4dd2d483bd776ea32408a04dea9b07964778697a8e47a85dfa886657fded","st":[8,990,3],"unstructured":"no","semantic_type_hint":"count"} */ /// Number of personas in the catalog.
    #[schemars(
        description = "Number of personas in the catalog",
        extend("x-oscal-subid" = "obs.agent.persona.count.observe@v1")
    )]
    pub persona_count: usize,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"application_component","ip":[80,930],"pii":[260,740]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1937d0319066bb656d1d3d7e89afb49311a1e562ef4a0a022e1fd1a3ce16753a","st":[3,980,3],"unstructured":"yes","semantic_type_hint":"collection"} */ /// Available personas.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"identity_access","ip":[20,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fda3569f9b5ea0879fabf01ced355a48ad626dc12b9b26b5becd962c7444a3e8","st":[19,380,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Agent type to get identity for.
    pub agent_type: String,
}

/// Output for GetIdentity method.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "obs.agent.persona.identity.get.output@v1"))]
pub struct GetIdentityOutput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"identity_access","ip":[40,960],"pii":[450,570]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"b2c07b4fefbe0ebaba551bcd0a3ba7e992eb1d8f9e38ccf2aaf6e1575c3c67f5","st":[65,950,3],"unstructured":"yes","semantic_type_hint":"structured_record"} */ /// The persona identity, if found.
    pub persona: Option<Persona>,
}

/// Input for SetIdentity method.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "mut.agent.persona.identity.set.input@v1"))]
pub struct SetIdentityInput {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_977a3746f2ab4b789b86d8eb_structured-v3_2","chunk_sha256":"4f3913cbcc77723a7c2393f8d129d45870e230a1f667cfa1b56750fabeef104f","source_sha256":"03b5f397d4b970a7ee33c7c1181f0d9384d24de9ee3cff091ce3aae7215f4364","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/ia/ia-4.md","version_id":"ver_977a3746f2ab4b789b86d8eb"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":780,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"7b013d7dbf3a8a0b28703e76be3766d56d117a86ce61bc0e9f7832b16e783b86","st":[19,460,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Agent type to set identity for.
    pub agent_type: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"identity_access","ip":[40,960],"pii":[630,540]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"558da804d25754b681383c0c0bf8e7c9df566cd4cff51d7235300dc40b33d7b7","st":[66,900,3],"unstructured":"yes","semantic_type_hint":"text"} */ /// New name.
    pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"identity_access","ip":[40,960],"pii":[420,580]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"94ee61a0b94fe931d921aab369334549b89def83cf9b561b20a62aa00ca76a0c","st":[14,960,1],"unstructured":"yes","semantic_type_hint":"description"} */ /// New description (optional).
    #[serde(default)]
    pub description: Option<String>,
}

/// Input for Authenticate method.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "mut.agent.persona.authenticate.input@v1"))]
pub struct AuthenticateInput {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_35f5eb891275eba8d69849ee_structured-v2_2393","chunk_sha256":"580acf708bb076dfba8836232f4d6d7c1f4cf3be481fc699fccbad334c8e2f8e","source_sha256":"9ada1f640b91072b96ffed1fd469cbef62fab4a4b53817088c603c2a7111f6ff","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_35f5eb891275eba8d69849ee"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":960,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"89f9f8a7112030b310c9853f97c568eef850f7861a38d056900ad18156bf888d","st":[19,520,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Agent type to authenticate.
    pub agent_type: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_5168","chunk_sha256":"48b8bc6b4fc316a132f1e8b4598c56f72fe36b3b29e5716bdd86a7c2a679be63","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"identity_access","pii":[640,590]},"rubric":"field-context-grounded-v3-shared","secret":"yes","semantic_role":"credential","source_fingerprint":"8e3bf04eaccb50dc1bdb2237db8794b5737ee1fe853f86d1488236a6f9c00139","st":[35,950,3],"unstructured":"yes","semantic_type_hint":"map"} */ /// Credentials map.
    pub credentials: std::collections::HashMap<String, String>,
}

/// Output for Authenticate method.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "obs.agent.persona.authenticate.output@v1"))]
pub struct AuthenticateOutput {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_5198","chunk_sha256":"6a023629a57e31b3a1c1f75cb583d5f993b0d3d0417dab1ca60c3f4cdc11b4a0","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"outcome","source_fingerprint":"cf5788338e19349d2e433119f3770e1e138eb44037d67c1489a3b26676b9d6a9","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// Whether authentication succeeded.
    pub authenticated: bool,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_5198","chunk_sha256":"6a023629a57e31b3a1c1f75cb583d5f993b0d3d0417dab1ca60c3f4cdc11b4a0","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"yes","semantic_role":"credential","source_fingerprint":"f2d00a92cfb5b31a5f9f714b1ecc0fbeaa574ef43c8dd30346ba82d25d8207a9","st":[10,1000,3],"unstructured":"yes","semantic_type_hint":"credential_token"} */ /// Auth token, if successful.
    #[serde(default)]
    pub token: Option<String>,
}

/// Input for Execute — run a catalog agent operation.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "mut.agent.persona.execute.input@v1"))]
pub struct ExecuteInput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":210,"context":"workflow_operation","ip":[10,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"da9003fdd64b3276a8221f6ab51f8333b5fa623f20e375b2a45dc228917e26b7","st":[19,710,3],"unstructured":"yes","semantic_type_hint":"enum_discriminator"} */ /// Agent type from the catalog (e.g. rust-pro, memory).
    pub agent_type: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"ai_agent","evidence":[{"chunk_id":"chk_ver_e8e7ad253323db5b3b6d5249_structured-v3_3","chunk_sha256":"943cc430c0bb0c6ac7d22f3f0e175946a4217f5b47680ee43362428dea8a6fee","source_sha256":"318d7494e4cf7ec81d0648f7d229174c0df6985866cfb2032abdf37adad7bc24","source_uri":"https://raw.githubusercontent.com/oscal-compass/agentic-agile-authoring/bc0883cafab6067c25e05b65570c367a464c0e08/docs/architecture.md","version_id":"ver_e8e7ad253323db5b3b6d5249"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"action","source_fingerprint":"d64b79ae7bccd689b01e4db11e96594b07621bfc7f43369ce099f7734e15b361","st":[66,330,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Operation name advertised by that agent.
    pub operation: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"workflow_operation","ip":[40,970],"pii":[420,590]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"442e19494a8049640a389236c2c5c8a6cbd618b27a66387cab04e6592d5170cc","st":[22,770,3],"unstructured":"yes","semantic_type_hint":"file_path"} */ /// Optional working path.
    #[serde(default)]
    pub path: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"arbitrary_content","ip":[50,950],"pii":[620,620]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"feabf0390f87ff88d9f2458fb7fdc037c8c533ae4fb0838f9adf5794e54ff1fc","st":[55,980,3],"unstructured":"yes","semantic_type_hint":"query"} */ /// Free-form query (persona agents).
    #[serde(default)]
    pub query: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"workflow_operation","ip":[80,930],"pii":[540,540]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7be50dba5523c81d27ac220ca6a093a27ad9452726d574c38403935d41d9927c","st":[35,560,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Operation arguments object.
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
"group#92e479cc8526135ddc013a49eae762be99e18ad7f20135a4782399f21860d4b1":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_99","chunk_sha256":"1bf06a12b03a1a583b15912e99a98fbd27df36babd7d381ab04ab6da13ae6be1","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":620,"context":"identity_access","pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"92e479cc8526135ddc013a49eae762be99e18ad7f20135a4782399f21860d4b1","st":[24,360,3],"unstructured":"yes","targets":["method_result:get_identity#/methods/get_identity/returns/$defs/Persona/properties/agent_type","state#/fields/personas/field_type/array/object/agent_type"]},
"group#6cbdc0fa5a1266ed41e7c3028f733339e5e31ee43aed9a183544a1e5c113a835":{"direct_pii":"yes","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_101","chunk_sha256":"d780d76404e8afc068bf26d6a7427d032af2a61e765d07acbb654d11f2e495e1","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":570,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"6cbdc0fa5a1266ed41e7c3028f733339e5e31ee43aed9a183544a1e5c113a835","st":[66,890,3],"unstructured":"yes","targets":["method_result:get_identity#/methods/get_identity/returns/$defs/Persona/properties/name","state#/fields/personas/field_type/array/object/name"]},
"group#324d90cf65286501e4d5b3a3133a997e290ac30acfaabc4de5c2d3869acb51d0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"identity_access","ip":[30,970],"pii":[210,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"324d90cf65286501e4d5b3a3133a997e290ac30acfaabc4de5c2d3869acb51d0","st":[14,960,1],"unstructured":"yes","targets":["method_result:get_identity#/methods/get_identity/returns/$defs/Persona/properties/description","state#/fields/personas/field_type/array/object/description"]},
"group#36c3814508ffb14d8760ce9cdc576b7b218cc823409df02628a60698f9cd63d9":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"code_schema","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"36c3814508ffb14d8760ce9cdc576b7b218cc823409df02628a60698f9cd63d9","st":[19,900,3],"unstructured":"unresolved","targets":["method_result:get_identity#/methods/get_identity/returns/$defs/Persona/properties/category"]},
"group#70e8b90f48e6e59d39e79b0944fcb4b3b4b04613b7a0c60236333a5d8599bdf6":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"code_schema","ip":[50,960],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"70e8b90f48e6e59d39e79b0944fcb4b3b4b04613b7a0c60236333a5d8599bdf6","st":[3,950,3],"unstructured":"yes","targets":["method_result:get_identity#/methods/get_identity/returns/$defs/Persona/properties/operations","state#/fields/personas/field_type/array/object/operations"]},
"group#3c97f5c3eb1a57a80090e96bb0cf22967c33e23fb293a74500d19a411960b1af":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"code_schema","ip":[60,950],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3c97f5c3eb1a57a80090e96bb0cf22967c33e23fb293a74500d19a411960b1af","st":[3,940,3],"unstructured":"yes","targets":["method_result:get_identity#/methods/get_identity/returns/$defs/Persona/properties/operation_schemas"]},
"group#948f2586e6bbdc690874ca42c0b73c9dfce6f5ea57718d3654488b840a6b0443":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"code_schema","ip":[50,960],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"948f2586e6bbdc690874ca42c0b73c9dfce6f5ea57718d3654488b840a6b0443","st":[66,370,3],"unstructured":"yes","targets":["method_result:get_identity#/methods/get_identity/returns/$defs/PersonaOperationSchema/properties/name"]},
"group#38ff25abf06b73f5ffdf899c10370d6f9b970a994a0abef453d1c5fe7d45a1b5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"code_schema","ip":[50,960],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"38ff25abf06b73f5ffdf899c10370d6f9b970a994a0abef453d1c5fe7d45a1b5","st":[14,960,1],"unstructured":"yes","targets":["method_result:get_identity#/methods/get_identity/returns/$defs/PersonaOperationSchema/properties/description"]},
"group#feb3dbb6b07fa6efb33b6a98b56d9063810d1b23e9a43267412da0fda61497b6":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"code_schema","ip":[90,910],"pii":[220,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"feb3dbb6b07fa6efb33b6a98b56d9063810d1b23e9a43267412da0fda61497b6","st":[65,480,3],"unstructured":"yes","targets":["method_result:get_identity#/methods/get_identity/returns/$defs/PersonaOperationSchema/properties/input_schema","state#/fields/personas/field_type/array/object/operation_schemas/field_type/array/object/input_schema"]},
"group#aed3788f873ba8031471b118f675de0c87701635d3b2a84c68c7bee3d3217352":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"code_schema","ip":[110,900],"pii":[180,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"aed3788f873ba8031471b118f675de0c87701635d3b2a84c68c7bee3d3217352","st":[65,350,3],"unstructured":"yes","targets":["method_result:get_identity#/methods/get_identity/returns/$defs/PersonaOperationSchema/properties/output_schema","state#/fields/personas/field_type/array/object/operation_schemas/field_type/array/object/output_schema"]},
"group#c041c3f70db8a34bfa4e1dc4d651ce5748f4dbc5cf30b11e77fc64c0122a8125":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"application_component","ip":[20,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"c041c3f70db8a34bfa4e1dc4d651ce5748f4dbc5cf30b11e77fc64c0122a8125","st":[64,960,1],"unstructured":"yes","targets":["state#/fields/status"]},
"group#de4d4dd2d483bd776ea32408a04dea9b07964778697a8e47a85dfa886657fded":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"structural_metadata","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"de4d4dd2d483bd776ea32408a04dea9b07964778697a8e47a85dfa886657fded","st":[8,990,3],"unstructured":"no","targets":["state#/fields/persona_count"]},
"group#1937d0319066bb656d1d3d7e89afb49311a1e562ef4a0a022e1fd1a3ce16753a":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"application_component","ip":[80,930],"pii":[260,740]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1937d0319066bb656d1d3d7e89afb49311a1e562ef4a0a022e1fd1a3ce16753a","st":[3,980,3],"unstructured":"yes","targets":["state#/fields/personas"]},
"group#fda3569f9b5ea0879fabf01ced355a48ad626dc12b9b26b5becd962c7444a3e8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"identity_access","ip":[20,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fda3569f9b5ea0879fabf01ced355a48ad626dc12b9b26b5becd962c7444a3e8","st":[19,380,3],"unstructured":"yes","targets":["method_input:get_identity#/methods/get_identity/args/properties/agent_type"]},
"group#b2c07b4fefbe0ebaba551bcd0a3ba7e992eb1d8f9e38ccf2aaf6e1575c3c67f5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"identity_access","ip":[40,960],"pii":[450,570]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"b2c07b4fefbe0ebaba551bcd0a3ba7e992eb1d8f9e38ccf2aaf6e1575c3c67f5","st":[65,950,3],"unstructured":"yes","targets":["method_result:get_identity#/methods/get_identity/returns/properties/persona"]},
"group#7b013d7dbf3a8a0b28703e76be3766d56d117a86ce61bc0e9f7832b16e783b86":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_977a3746f2ab4b789b86d8eb_structured-v3_2","chunk_sha256":"4f3913cbcc77723a7c2393f8d129d45870e230a1f667cfa1b56750fabeef104f","source_sha256":"03b5f397d4b970a7ee33c7c1181f0d9384d24de9ee3cff091ce3aae7215f4364","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/ia/ia-4.md","version_id":"ver_977a3746f2ab4b789b86d8eb"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":780,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"7b013d7dbf3a8a0b28703e76be3766d56d117a86ce61bc0e9f7832b16e783b86","st":[19,460,3],"unstructured":"yes","targets":["method_input:set_identity#/methods/set_identity/args/properties/agent_type"]},
"group#558da804d25754b681383c0c0bf8e7c9df566cd4cff51d7235300dc40b33d7b7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"identity_access","ip":[40,960],"pii":[630,540]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"558da804d25754b681383c0c0bf8e7c9df566cd4cff51d7235300dc40b33d7b7","st":[66,900,3],"unstructured":"yes","targets":["method_input:set_identity#/methods/set_identity/args/properties/name"]},
"group#94ee61a0b94fe931d921aab369334549b89def83cf9b561b20a62aa00ca76a0c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"identity_access","ip":[40,960],"pii":[420,580]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"94ee61a0b94fe931d921aab369334549b89def83cf9b561b20a62aa00ca76a0c","st":[14,960,1],"unstructured":"yes","targets":["method_input:set_identity#/methods/set_identity/args/properties/description"]},
"group#89f9f8a7112030b310c9853f97c568eef850f7861a38d056900ad18156bf888d":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_35f5eb891275eba8d69849ee_structured-v2_2393","chunk_sha256":"580acf708bb076dfba8836232f4d6d7c1f4cf3be481fc699fccbad334c8e2f8e","source_sha256":"9ada1f640b91072b96ffed1fd469cbef62fab4a4b53817088c603c2a7111f6ff","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_35f5eb891275eba8d69849ee"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":960,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"89f9f8a7112030b310c9853f97c568eef850f7861a38d056900ad18156bf888d","st":[19,520,3],"unstructured":"yes","targets":["method_input:authenticate#/methods/authenticate/args/properties/agent_type"]},
"group#8e3bf04eaccb50dc1bdb2237db8794b5737ee1fe853f86d1488236a6f9c00139":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_5168","chunk_sha256":"48b8bc6b4fc316a132f1e8b4598c56f72fe36b3b29e5716bdd86a7c2a679be63","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"identity_access","pii":[640,590]},"rubric":"field-context-grounded-v3-shared","secret":"yes","semantic_role":"credential","source_fingerprint":"8e3bf04eaccb50dc1bdb2237db8794b5737ee1fe853f86d1488236a6f9c00139","st":[35,950,3],"unstructured":"yes","targets":["method_input:authenticate#/methods/authenticate/args/properties/credentials"]},
"group#cf5788338e19349d2e433119f3770e1e138eb44037d67c1489a3b26676b9d6a9":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_5198","chunk_sha256":"6a023629a57e31b3a1c1f75cb583d5f993b0d3d0417dab1ca60c3f4cdc11b4a0","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"outcome","source_fingerprint":"cf5788338e19349d2e433119f3770e1e138eb44037d67c1489a3b26676b9d6a9","st":[1,1000,3],"unstructured":"no","targets":["method_result:authenticate#/methods/authenticate/returns/properties/authenticated"]},
"group#f2d00a92cfb5b31a5f9f714b1ecc0fbeaa574ef43c8dd30346ba82d25d8207a9":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_5198","chunk_sha256":"6a023629a57e31b3a1c1f75cb583d5f993b0d3d0417dab1ca60c3f4cdc11b4a0","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"yes","semantic_role":"credential","source_fingerprint":"f2d00a92cfb5b31a5f9f714b1ecc0fbeaa574ef43c8dd30346ba82d25d8207a9","st":[10,1000,3],"unstructured":"yes","targets":["method_result:authenticate#/methods/authenticate/returns/properties/token"]},
"group#da9003fdd64b3276a8221f6ab51f8333b5fa623f20e375b2a45dc228917e26b7":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":210,"context":"workflow_operation","ip":[10,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"da9003fdd64b3276a8221f6ab51f8333b5fa623f20e375b2a45dc228917e26b7","st":[19,710,3],"unstructured":"yes","targets":["method_input:execute#/methods/execute/args/properties/agent_type"]},
"group#d64b79ae7bccd689b01e4db11e96594b07621bfc7f43369ce099f7734e15b361":{"direct_pii":"no","domain":"ai_agent","evidence":[{"chunk_id":"chk_ver_e8e7ad253323db5b3b6d5249_structured-v3_3","chunk_sha256":"943cc430c0bb0c6ac7d22f3f0e175946a4217f5b47680ee43362428dea8a6fee","source_sha256":"318d7494e4cf7ec81d0648f7d229174c0df6985866cfb2032abdf37adad7bc24","source_uri":"https://raw.githubusercontent.com/oscal-compass/agentic-agile-authoring/bc0883cafab6067c25e05b65570c367a464c0e08/docs/architecture.md","version_id":"ver_e8e7ad253323db5b3b6d5249"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"action","source_fingerprint":"d64b79ae7bccd689b01e4db11e96594b07621bfc7f43369ce099f7734e15b361","st":[66,330,3],"unstructured":"yes","targets":["method_input:execute#/methods/execute/args/properties/operation"]},
"group#442e19494a8049640a389236c2c5c8a6cbd618b27a66387cab04e6592d5170cc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"workflow_operation","ip":[40,970],"pii":[420,590]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"442e19494a8049640a389236c2c5c8a6cbd618b27a66387cab04e6592d5170cc","st":[22,770,3],"unstructured":"yes","targets":["method_input:execute#/methods/execute/args/properties/path"]},
"group#feabf0390f87ff88d9f2458fb7fdc037c8c533ae4fb0838f9adf5794e54ff1fc":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"arbitrary_content","ip":[50,950],"pii":[620,620]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"feabf0390f87ff88d9f2458fb7fdc037c8c533ae4fb0838f9adf5794e54ff1fc","st":[55,980,3],"unstructured":"yes","targets":["method_input:execute#/methods/execute/args/properties/query"]},
"group#7be50dba5523c81d27ac220ca6a093a27ad9452726d574c38403935d41d9927c":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"workflow_operation","ip":[80,930],"pii":[540,540]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7be50dba5523c81d27ac220ca6a093a27ad9452726d574c38403935d41d9927c","st":[35,560,3],"unstructured":"yes","targets":["method_input:execute#/methods/execute/args/properties/args"]},
"group#8049ebf16de3aecd9f8dd2309397d4f6ef916772093c56bcaa4a56dbd24dae31":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"application_component","ip":[50,960],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8049ebf16de3aecd9f8dd2309397d4f6ef916772093c56bcaa4a56dbd24dae31","st":[65,540,3],"unstructured":"yes","targets":["state#/fields/personas/field_type/array"]},
"group#4470fa19c8831c4a42bc3b1a2dc8a2c0eced2f78e7c57acd2d916e52f5af3474":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":270,"context":"application_component","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4470fa19c8831c4a42bc3b1a2dc8a2c0eced2f78e7c57acd2d916e52f5af3474","st":[19,910,3],"unstructured":"yes","targets":["state#/fields/personas/field_type/array/object/category"]},
"group#7e229809b48434d42a7c50e76ef85cdedcc9e0479813a87c4d8549c120ffcfdb":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"code_schema","ip":[90,930],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7e229809b48434d42a7c50e76ef85cdedcc9e0479813a87c4d8549c120ffcfdb","st":[3,980,3],"unstructured":"yes","targets":["state#/fields/personas/field_type/array/object/operation_schemas"]},
"group#86283be8d0eae51748da593a6d4bd03d35b7625ca8e0e3832b3b203337797ff6":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"code_schema","ip":[60,950],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"86283be8d0eae51748da593a6d4bd03d35b7625ca8e0e3832b3b203337797ff6","st":[65,600,3],"unstructured":"yes","targets":["state#/fields/personas/field_type/array/object/operation_schemas/field_type/array"]},
"group#0920b9d25b3d74b135723aadc69a3084eb19e5bb6d2a65623b4604f3918e0c28":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"code_schema","ip":[40,970],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"0920b9d25b3d74b135723aadc69a3084eb19e5bb6d2a65623b4604f3918e0c28","st":[14,960,1],"unstructured":"yes","targets":["state#/fields/personas/field_type/array/object/operation_schemas/field_type/array/object/description"]},
"group#728b82e837788c15dfd20866baafeeb70821d958827c8ca78283a09273268ad0":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"code_schema","ip":[40,970],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"728b82e837788c15dfd20866baafeeb70821d958827c8ca78283a09273268ad0","st":[66,400,3],"unstructured":"yes","targets":["state#/fields/personas/field_type/array/object/operation_schemas/field_type/array/object/name"]},
"group#299a184511be1361b8205fe8bd319cce8b0c4b80f180f5f3d125510089d978dd":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"workflow_operation","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"299a184511be1361b8205fe8bd319cce8b0c4b80f180f5f3d125510089d978dd","st":[66,440,3],"unstructured":"yes","targets":["state#/fields/personas/field_type/array/object/operations/field_type/array"]},
"group#65604b3d99595cbb5044457eda72f24071c8b3405445881ead98df0b6d91a57f":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_5119","chunk_sha256":"65ecae594460921453e2ea33be2a97a5bdbdf9267eeaa6fd6351b4091ff574ae","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"identity_access","pii":[940,690]},"rubric":"field-context-grounded-v3-shared","secret":"yes","semantic_role":"unresolved","source_fingerprint":"65604b3d99595cbb5044457eda72f24071c8b3405445881ead98df0b6d91a57f","st":[65,1000,2],"unstructured":"yes","targets":["method_input:authenticate#/methods/authenticate/args"]},
"group#62e7ec9b6eaf7d385a889149bfbe152714dd55a1f45674905ad6a90cde327ee0":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_bf9e4a606076a9a6ab379d78_structured-v2_2795","chunk_sha256":"f37af1a0937fc3b591bdaa6a0227c0ec4b5a0350cc921cb5ec08cfb9dd748472","source_sha256":"a408708dcc11c864ebf98e8df9f64c07e0daf778e33f8bd71b40120da3db6a96","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_bf9e4a606076a9a6ab379d78"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"identity_access","pii":[750,580]},"rubric":"field-context-grounded-v3-shared","secret":"yes","semantic_role":"credential","source_fingerprint":"62e7ec9b6eaf7d385a889149bfbe152714dd55a1f45674905ad6a90cde327ee0","st":[10,820,3],"unstructured":"yes","targets":["method_input:authenticate#/methods/authenticate/args/properties/credentials/additionalProperties"]},
"group#cbbddf44bb22dc8f7b68fcf2245e7771f694e84c3f822f0a9d0cdc9008f33231":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"identity_access","ip":[10,990],"pii":[670,600]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cbbddf44bb22dc8f7b68fcf2245e7771f694e84c3f822f0a9d0cdc9008f33231","st":[65,1000,2],"unstructured":"yes","targets":["method_result:authenticate#/methods/authenticate/returns"]},
"group#5d1b4c8805b5fe2f20633cecda94f6678e72331dcf52beef2719047a8ef66aed":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"workflow_operation","ip":[30,970],"pii":[120,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5d1b4c8805b5fe2f20633cecda94f6678e72331dcf52beef2719047a8ef66aed","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:delete_trigger#/methods/delete_trigger/args"]},
"group#a491ad2cd4ba12318b9e8cb944d3183fd9ed06955b04a61f3b91fc7dc144f410":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"code_schema","ip":[20,980],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a491ad2cd4ba12318b9e8cb944d3183fd9ed06955b04a61f3b91fc7dc144f410","st":[58,1000,2],"unstructured":"no","targets":["method_input:delete_trigger#/methods/delete_trigger/args/additionalProperties"]},
"group#a63fd3cad77dbc2a83c798c869498705542a9453a1fda3bb07a9cba3bf131f3b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"workflow_operation","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a63fd3cad77dbc2a83c798c869498705542a9453a1fda3bb07a9cba3bf131f3b","st":[76,840,3],"unstructured":"no","targets":["method_input:delete_trigger#/methods/delete_trigger/args/properties/expected_revision"]},
"group#459196dbcb6ccc97b800fd92b5dcd94922b20a73ceecb20f0d6d952ee9ea2204":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"workflow_operation","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"459196dbcb6ccc97b800fd92b5dcd94922b20a73ceecb20f0d6d952ee9ea2204","st":[57,920,3],"unstructured":"yes","targets":["method_input:delete_trigger#/methods/delete_trigger/args/properties/trigger_id"]},
"group#5356b5d5f3329041c25e6c7a4ea0d76d66d78822f3b2970b8234a09f15fe4b1f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"code_schema","ip":[30,970],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5356b5d5f3329041c25e6c7a4ea0d76d66d78822f3b2970b8234a09f15fe4b1f","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:delete_trigger#/methods/delete_trigger/returns"]},
"group#7dff4cd1da7d37a1481f2313bd3e54fda0e88a857a76fec9558ae1ad512ea3a9":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"code_schema","ip":[30,970],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7dff4cd1da7d37a1481f2313bd3e54fda0e88a857a76fec9558ae1ad512ea3a9","st":[58,1000,2],"unstructured":"no","targets":["method_result:delete_trigger#/methods/delete_trigger/returns/additionalProperties"]},
"group#58543dc0dcbbb945df1757d4d7f9259d881def997ea7c7899e942bd8e877088b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"workflow_operation","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"58543dc0dcbbb945df1757d4d7f9259d881def997ea7c7899e942bd8e877088b","st":[1,1000,3],"unstructured":"no","targets":["method_result:delete_trigger#/methods/delete_trigger/returns/properties/deleted"]},
"group#0af89d7068d629bb61a641890fe8cc2f79d136ee4fb2216c878e078d183a20a4":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"workflow_operation","ip":[10,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0af89d7068d629bb61a641890fe8cc2f79d136ee4fb2216c878e078d183a20a4","st":[76,840,3],"unstructured":"no","targets":["method_result:delete_trigger#/methods/delete_trigger/returns/properties/revision"]},
"group#b11703a454188bbf45f6d613f47bd4df4c4a592201cdd22a4bb7c7aa8c0f2344":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"workflow_operation","ip":[40,960],"pii":[350,660]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b11703a454188bbf45f6d613f47bd4df4c4a592201cdd22a4bb7c7aa8c0f2344","st":[65,1000,2],"unstructured":"yes","targets":["method_input:execute#/methods/execute/args"]},
"group#ac445abc60599a6c255c1632eccb5c23b0363f1f06667823b358a3106c10a8d2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"workflow_operation","ip":[80,920],"pii":[380,620]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ac445abc60599a6c255c1632eccb5c23b0363f1f06667823b358a3106c10a8d2","st":[65,1000,2],"unstructured":"yes","targets":["method_result:execute#/methods/execute/returns"]},
"group#31bde1e66ae5d023d3c020d379263a42023bb5e55a2d9a8ec352d269d07ed32d":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"workflow_operation","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"31bde1e66ae5d023d3c020d379263a42023bb5e55a2d9a8ec352d269d07ed32d","st":[19,700,3],"unstructured":"yes","targets":["method_result:execute#/methods/execute/returns/properties/agent_type"]},
"group#ee30782d7435ba3a0ffb7ea12397afc0b194aefaacbe1f8fecd43d7884e1933e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"arbitrary_content","ip":[100,900],"pii":[400,610]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"ee30782d7435ba3a0ffb7ea12397afc0b194aefaacbe1f8fecd43d7884e1933e","st":[6,990,3],"unstructured":"yes","targets":["method_result:execute#/methods/execute/returns/properties/data"]},
"group#59c50ff73d6cc9c7c9dbc585b0a14a6a2624f271f71f1105237736789fbd3ce9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"workflow_operation","ip":[30,970],"pii":[320,680]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"59c50ff73d6cc9c7c9dbc585b0a14a6a2624f271f71f1105237736789fbd3ce9","st":[66,640,3],"unstructured":"yes","targets":["method_result:execute#/methods/execute/returns/properties/message"]},
"group#2dd10931f89edb448d02ac487a15f6f62a22b05a34caacfd590900d2c6fa0e13":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"structural_metadata","ip":[20,980],"pii":[310,700]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2dd10931f89edb448d02ac487a15f6f62a22b05a34caacfd590900d2c6fa0e13","st":[35,410,3],"unstructured":"yes","targets":["method_result:execute#/methods/execute/returns/properties/metadata"]},
"group#272ca298c7adb3ccd8af007650fc24529e7bd5e79f28390a304c93dc6477d270":{"direct_pii":"no","domain":"audit","evidence":[{"chunk_id":"chk_ver_e823fd303d024a79cf4c1bfb_structured-v3_350","chunk_sha256":"ccc411ab7f3ec54d5f14f51f3ef9f788a41a8681e93c7c27bd2c414b5ad3fe83","source_sha256":"fd68bad4c1fee98dd1b2511884b585fb1f14265d4c5693d0492a25dd66e73dde","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-171/rev3/json/NIST_SP800-171_rev3_catalog.json","version_id":"ver_e823fd303d024a79cf4c1bfb"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"action","source_fingerprint":"272ca298c7adb3ccd8af007650fc24529e7bd5e79f28390a304c93dc6477d270","st":[4,440,3],"unstructured":"yes","targets":["method_result:execute#/methods/execute/returns/properties/operation"]},
"group#c4fc5380ae50e682e0632ccfb4f57226e26f1173cd4e2a9ad6143097eff42d29":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"workflow_operation","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"c4fc5380ae50e682e0632ccfb4f57226e26f1173cd4e2a9ad6143097eff42d29","st":[1,990,3],"unstructured":"no","targets":["method_result:execute#/methods/execute/returns/properties/success"]},
"group#e27cd62c3b2780c7dbf4eb6da44b551f0a2f046beda1a1ef97aa5b359001accc":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"identity_access","ip":[20,980],"pii":[500,490]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e27cd62c3b2780c7dbf4eb6da44b551f0a2f046beda1a1ef97aa5b359001accc","st":[65,1000,2],"unstructured":"yes","targets":["method_input:get_identity#/methods/get_identity/args"]},
"group#b046cf32efaf688341cd1d5823bf7a0ee75dce9a766150de84b61f41beb464e0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"identity_access","ip":[40,970],"pii":[250,750]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b046cf32efaf688341cd1d5823bf7a0ee75dce9a766150de84b61f41beb464e0","st":[65,1000,2],"unstructured":"yes","targets":["method_result:get_identity#/methods/get_identity/returns"]},
"group#146986f333421c1a3877bc1a9b7573635d512b94fe169a05358d89a1cfe71707":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"code_schema","ip":[40,970],"pii":[170,810]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"146986f333421c1a3877bc1a9b7573635d512b94fe169a05358d89a1cfe71707","st":[65,970,3],"unstructured":"yes","targets":["method_result:get_identity#/methods/get_identity/returns/$defs/Persona"]},
"group#4887c44d26ab0020413561da75d95424f9546bdaf58822e1b9fe4dad8d8b0822":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"code_schema","ip":[50,960],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4887c44d26ab0020413561da75d95424f9546bdaf58822e1b9fe4dad8d8b0822","st":[59,1000,2],"unstructured":"yes","targets":["method_result:get_identity#/methods/get_identity/returns/$defs/Persona/properties/operation_schemas/items"]},
"group#5517a4c21620a209bffc4adbe33015c3194a69ea621db1bacae065eabce3212b":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"workflow_operation","ip":[20,980],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"5517a4c21620a209bffc4adbe33015c3194a69ea621db1bacae065eabce3212b","st":[4,490,3],"unstructured":"yes","targets":["method_result:get_identity#/methods/get_identity/returns/$defs/Persona/properties/operations/items"]},
"group#92b1fd83d123cc5198272f4e6cd37caac4894678aaab9d8a910fb90b996f45c7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"code_schema","ip":[30,970],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"92b1fd83d123cc5198272f4e6cd37caac4894678aaab9d8a910fb90b996f45c7","st":[65,730,3],"unstructured":"yes","targets":["method_result:get_identity#/methods/get_identity/returns/$defs/PersonaOperationSchema"]},
"group#6f318d5abae9dc3946cebe460c36818c803b2fc805f766c52a8590329b8441c5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"identity_access","ip":[30,970],"pii":[180,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6f318d5abae9dc3946cebe460c36818c803b2fc805f766c52a8590329b8441c5","st":[59,1000,2],"unstructured":"unresolved","targets":["method_result:get_identity#/methods/get_identity/returns/properties/persona/anyOf/0"]},
"group#080f9aca03b73908d372956b67a6e614e5c4d2b92657a7aecd41d606d10709d5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"identity_access","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"080f9aca03b73908d372956b67a6e614e5c4d2b92657a7aecd41d606d10709d5","st":[40,1000,2],"unstructured":"no","targets":["method_result:get_identity#/methods/get_identity/returns/properties/persona/anyOf/1"]},
"group#ffeeaaec99d77dafe424475ffffb4af99e4a89b979efb2f855d09f2b81d8621b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"code_schema","ip":[40,970],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ffeeaaec99d77dafe424475ffffb4af99e4a89b979efb2f855d09f2b81d8621b","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:list_triggers#/methods/list_triggers/args"]},
"group#687fb8a0c8462ae50ab826e11ada15cce50f6821bbb09d90c3d7c717af4a4236":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"code_schema","ip":[20,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"687fb8a0c8462ae50ab826e11ada15cce50f6821bbb09d90c3d7c717af4a4236","st":[58,1000,2],"unstructured":"no","targets":["method_input:list_triggers#/methods/list_triggers/args/additionalProperties"]},
"group#db491a439392ca7d32cb09a840abde474286d30eea0a0e08c0a77aed96f49f3e":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"code_schema","ip":[30,970],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"db491a439392ca7d32cb09a840abde474286d30eea0a0e08c0a77aed96f49f3e","st":[65,1000,2],"unstructured":"yes","targets":["method_result:list_triggers#/methods/list_triggers/returns"]},
"group#c3381efa7745900f9af22a040b495bef91c409d32ad7a346d1cacc9eaca1a0d5":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"code_schema","ip":[40,960],"pii":[150,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c3381efa7745900f9af22a040b495bef91c409d32ad7a346d1cacc9eaca1a0d5","st":[65,830,3],"unstructured":"yes","targets":["method_input:set_trigger#/methods/set_trigger/args/$defs/AgentTrigger","method_result:list_triggers#/methods/list_triggers/returns/$defs/AgentTrigger","method_result:set_trigger#/methods/set_trigger/returns/$defs/AgentTrigger"]},
"group#4307f86b581ba5a32c64b9f1c605d76280850e2aadb9c6e95288dd8f00b2ea9b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"code_schema","ip":[40,970],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4307f86b581ba5a32c64b9f1c605d76280850e2aadb9c6e95288dd8f00b2ea9b","st":[58,1000,2],"unstructured":"no","targets":["method_input:set_trigger#/methods/set_trigger/args/$defs/AgentTrigger/additionalProperties","method_result:list_triggers#/methods/list_triggers/returns/$defs/AgentTrigger/additionalProperties","method_result:set_trigger#/methods/set_trigger/returns/$defs/AgentTrigger/additionalProperties"]},
"group#c937d212173dd192edf3042bd05d9b67e7ea04b8ca88fa2b88dd227dd9a068b8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_b31837cfa6a88670867edd5f_structured-v2_2634","chunk_sha256":"18ab5747cd102821ff2504946af6ac2e7c127b66df382eeb838782f22f600ec8","source_sha256":"2669049c8022811243fab135cc9e807212655386d040219b6d24c501d1573da9","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_b31837cfa6a88670867edd5f"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"identity_access","pii":[2380,400]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"c937d212173dd192edf3042bd05d9b67e7ea04b8ca88fa2b88dd227dd9a068b8","st":[60,990,3],"unstructured":"yes","targets":["method_input:set_trigger#/methods/set_trigger/args/$defs/AgentTrigger/properties/agent_session_id","method_result:list_triggers#/methods/list_triggers/returns/$defs/AgentTrigger/properties/agent_session_id","method_result:set_trigger#/methods/set_trigger/returns/$defs/AgentTrigger/properties/agent_session_id"]},
"group#cb14023f5c7a3d13c8c2163cd489e17a38b5147db3e9fe8f31d401f2c8ab0766":{"direct_pii":"no","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"identity_access","decisions":{"direct_pii":[910,2060],"linkable_pii":[910,2060]},"ip":[20,990],"pii":[60,950]},"rubric":"field-context-v5-semantic-choice","secret":"unresolved","semantic_role":"policy","source_fingerprint":"cb14023f5c7a3d13c8c2163cd489e17a38b5147db3e9fe8f31d401f2c8ab0766","st":[3,750,3],"unstructured":"yes","targets":["method_input:set_trigger#/methods/set_trigger/args/$defs/AgentTrigger/properties/allowed_methods","method_result:list_triggers#/methods/list_triggers/returns/$defs/AgentTrigger/properties/allowed_methods","method_result:set_trigger#/methods/set_trigger/returns/$defs/AgentTrigger/properties/allowed_methods"]},
"group#1e3e8a309dc873980bbb3b908c83839aed71464207cb485805301410aab9d17e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"identity_access","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1e3e8a309dc873980bbb3b908c83839aed71464207cb485805301410aab9d17e","st":[57,320,3],"unstructured":"yes","targets":["method_input:set_trigger#/methods/set_trigger/args/$defs/AgentTrigger/properties/allowed_methods/items","method_result:list_triggers#/methods/list_triggers/returns/$defs/AgentTrigger/properties/allowed_methods/items","method_result:set_trigger#/methods/set_trigger/returns/$defs/AgentTrigger/properties/allowed_methods/items"]},
"group#f7d9f69c6cfefa7983cac7ab209bc68f120ee8b06e08039be0110ac3cd9bd46a":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"workflow_operation","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"f7d9f69c6cfefa7983cac7ab209bc68f120ee8b06e08039be0110ac3cd9bd46a","st":[1,1000,3],"unstructured":"no","targets":["method_input:set_trigger#/methods/set_trigger/args/$defs/AgentTrigger/properties/enabled","method_result:list_triggers#/methods/list_triggers/returns/$defs/AgentTrigger/properties/enabled","method_result:set_trigger#/methods/set_trigger/returns/$defs/AgentTrigger/properties/enabled"]},
"group#9492cbfc0c161cdc9c099ec487ea6af799e6db914a63ae4147b1d3458613a1b8":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"application_component","ip":[180,830],"pii":[170,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9492cbfc0c161cdc9c099ec487ea6af799e6db914a63ae4147b1d3458613a1b8","st":[15,550,3],"unstructured":"yes","targets":["method_input:set_trigger#/methods/set_trigger/args/$defs/AgentTrigger/properties/instructions","method_result:list_triggers#/methods/list_triggers/returns/$defs/AgentTrigger/properties/instructions","method_result:set_trigger#/methods/set_trigger/returns/$defs/AgentTrigger/properties/instructions"]},
"group#c77d8502f7d5ba8c3324a2ee1e4a888d7aa9b6bc428ec9b50752773aa1d04d11":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"workflow_operation","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c77d8502f7d5ba8c3324a2ee1e4a888d7aa9b6bc428ec9b50752773aa1d04d11","st":[8,990,3],"unstructured":"no","targets":["method_input:set_trigger#/methods/set_trigger/args/$defs/AgentTrigger/properties/max_actions","method_result:list_triggers#/methods/list_triggers/returns/$defs/AgentTrigger/properties/max_actions","method_result:set_trigger#/methods/set_trigger/returns/$defs/AgentTrigger/properties/max_actions"]},
"group#409d567b2e0657b3db796e0055a7365ba1e5a7982ee5e8ff8fb43b5fd4887d98":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"workflow_operation","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"409d567b2e0657b3db796e0055a7365ba1e5a7982ee5e8ff8fb43b5fd4887d98","st":[62,1000,3],"unstructured":"no","targets":["method_input:set_trigger#/methods/set_trigger/args/$defs/AgentTrigger/properties/max_payload_bytes","method_result:list_triggers#/methods/list_triggers/returns/$defs/AgentTrigger/properties/max_payload_bytes","method_result:set_trigger#/methods/set_trigger/returns/$defs/AgentTrigger/properties/max_payload_bytes"]},
"group#b2801cca9fad8b31798cee76eff63faa7669fa17b10850a2d38ed3f5382ee187":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_1134","chunk_sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":510,"context":"workflow_operation"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"b2801cca9fad8b31798cee76eff63faa7669fa17b10850a2d38ed3f5382ee187","st":[17,1000,3],"unstructured":"no","targets":["method_input:set_trigger#/methods/set_trigger/args/$defs/AgentTrigger/properties/timeout_ms","method_result:list_triggers#/methods/list_triggers/returns/$defs/AgentTrigger/properties/timeout_ms","method_result:set_trigger#/methods/set_trigger/returns/$defs/AgentTrigger/properties/timeout_ms"]},
"group#31417920eb6db9bd4ccedb09a3172cb2e3308bcafaaae14cb26d8426cc03e9d6":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"workflow_operation","ip":[20,980],"pii":[140,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"31417920eb6db9bd4ccedb09a3172cb2e3308bcafaaae14cb26d8426cc03e9d6","st":[66,320,3],"unstructured":"yes","targets":["method_input:set_trigger#/methods/set_trigger/args/$defs/AgentTrigger/properties/topic_filter","method_result:list_triggers#/methods/list_triggers/returns/$defs/AgentTrigger/properties/topic_filter","method_result:set_trigger#/methods/set_trigger/returns/$defs/AgentTrigger/properties/topic_filter"]},
"group#ef94b62889de6eb6150e6df46168dfb4cabf4d4979730fe486963e04e8a8d999":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"structural_metadata","ip":[10,990],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"ef94b62889de6eb6150e6df46168dfb4cabf4d4979730fe486963e04e8a8d999","st":[57,960,3],"unstructured":"unresolved","targets":["method_input:set_trigger#/methods/set_trigger/args/$defs/AgentTrigger/properties/trigger_id","method_result:list_triggers#/methods/list_triggers/returns/$defs/AgentTrigger/properties/trigger_id","method_result:set_trigger#/methods/set_trigger/returns/$defs/AgentTrigger/properties/trigger_id"]},
"group#3a9a7f2fa0e02b55bcd064a347e68b858a3b6945c4bbde162e9d7345f4530e2c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"code_schema","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3a9a7f2fa0e02b55bcd064a347e68b858a3b6945c4bbde162e9d7345f4530e2c","st":[58,1000,2],"unstructured":"no","targets":["method_result:list_triggers#/methods/list_triggers/returns/additionalProperties"]},
"group#49055b86aec4401e41bd5b38a875dd4f3c18f5c6a4e352810223ef8a8ecb4aa9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"structural_metadata","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"49055b86aec4401e41bd5b38a875dd4f3c18f5c6a4e352810223ef8a8ecb4aa9","st":[76,690,3],"unstructured":"no","targets":["method_result:list_triggers#/methods/list_triggers/returns/properties/revision"]},
"group#c3bd8c5ba4a309785aea4713509d1967ae6b14506a91376d4b37ed1fc1323e61":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":270,"context":"workflow_operation","ip":[30,970],"pii":[440,570]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c3bd8c5ba4a309785aea4713509d1967ae6b14506a91376d4b37ed1fc1323e61","st":[3,990,3],"unstructured":"yes","targets":["method_result:list_triggers#/methods/list_triggers/returns/properties/triggers"]},
"group#e0002bd4767206d1282c69cb65fcd4d6481836133e17fd99aa4d427304e476e3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":280,"context":"structural_metadata","ip":[20,980],"pii":[200,810]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e0002bd4767206d1282c69cb65fcd4d6481836133e17fd99aa4d427304e476e3","st":[59,1000,2],"unstructured":"unresolved","targets":["method_result:list_triggers#/methods/list_triggers/returns/properties/triggers/items"]},
"group#4530ff6c8d2b3d1107567d7272fc7f0a0287b320227005f22c85e8aeae155114":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"identity_access","ip":[20,980],"pii":[930,620]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4530ff6c8d2b3d1107567d7272fc7f0a0287b320227005f22c85e8aeae155114","st":[65,1000,2],"unstructured":"yes","targets":["method_input:set_identity#/methods/set_identity/args"]},
"group#796929bf849ae73054571d9c53ed425260a6bdb6b43c6c4984ca6cd8c142af55":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"code_schema","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"796929bf849ae73054571d9c53ed425260a6bdb6b43c6c4984ca6cd8c142af55","st":[65,1000,2],"unstructured":"no","targets":["method_result:set_identity#/methods/set_identity/returns"]},
"group#dd731472b4d9a0f1b7930a7c830c2e1e73c99e4bb10ff8981ae33d13ab15012a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":280,"context":"code_schema","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"dd731472b4d9a0f1b7930a7c830c2e1e73c99e4bb10ff8981ae33d13ab15012a","st":[1,1000,3],"unstructured":"no","targets":["method_result:set_identity#/methods/set_identity/returns/properties/success"]},
"group#08f4e08b7ef5a3e138f13a51d9076c1c563be04eb3b666f1ed03b05124fea517":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"code_schema","ip":[30,970],"pii":[290,720]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"08f4e08b7ef5a3e138f13a51d9076c1c563be04eb3b666f1ed03b05124fea517","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:set_trigger#/methods/set_trigger/args"]},
"group#46d2f75d3b3d8edf136985bad032142d604b63b00d4135b3799e56e41fe1ddb0":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"code_schema","ip":[30,970],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"46d2f75d3b3d8edf136985bad032142d604b63b00d4135b3799e56e41fe1ddb0","st":[58,1000,2],"unstructured":"no","targets":["method_input:set_trigger#/methods/set_trigger/args/additionalProperties"]},
"group#0372da5ae3ef0aefb064794c543cb36c473a2c9ef5cc625702af9728428e2c78":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"structural_metadata","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0372da5ae3ef0aefb064794c543cb36c473a2c9ef5cc625702af9728428e2c78","st":[76,930,3],"unstructured":"no","targets":["method_input:set_trigger#/methods/set_trigger/args/properties/expected_revision"]},
"group#253917c44bc2750a321a870703a7d31e40ccfc8978a2672fc5e6f235591b6b28":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"workflow_operation","ip":[40,960],"pii":[220,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"253917c44bc2750a321a870703a7d31e40ccfc8978a2672fc5e6f235591b6b28","st":[59,740,3],"unstructured":"unresolved","targets":["method_input:set_trigger#/methods/set_trigger/args/properties/trigger"]},
"group#9d8dfc35a978d0aa50834b7d11b539f1d52195990a79e60e2bdc46074c554b84":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"code_schema","ip":[20,980],"pii":[230,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9d8dfc35a978d0aa50834b7d11b539f1d52195990a79e60e2bdc46074c554b84","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:set_trigger#/methods/set_trigger/returns"]},
"group#9066ed5f732f95dd3f8a7e303ee6e4c7957b10526894166c55e360e837c671ef":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"code_schema","ip":[20,980],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9066ed5f732f95dd3f8a7e303ee6e4c7957b10526894166c55e360e837c671ef","st":[58,1000,2],"unstructured":"no","targets":["method_result:set_trigger#/methods/set_trigger/returns/additionalProperties"]},
"group#06e383422786b4b8f2ec9d56ce5e9143967f44f9881b1eb2403dafebe619fb05":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"structural_metadata","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"06e383422786b4b8f2ec9d56ce5e9143967f44f9881b1eb2403dafebe619fb05","st":[1,1000,3],"unstructured":"no","targets":["method_result:set_trigger#/methods/set_trigger/returns/properties/created"]},
"group#e83670fd812ccc58f73001c22e792f3a8c4cf14bec7db853c55b4b5b6fe0971b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"structural_metadata","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e83670fd812ccc58f73001c22e792f3a8c4cf14bec7db853c55b4b5b6fe0971b","st":[76,730,3],"unstructured":"no","targets":["method_result:set_trigger#/methods/set_trigger/returns/properties/revision"]},
"group#b9c923a7743a0c1c8b9be231feab68ce5339265cbf0da48f5d0fe2cb46e9d47c":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"application_component","ip":[40,970],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b9c923a7743a0c1c8b9be231feab68ce5339265cbf0da48f5d0fe2cb46e9d47c","st":[59,500,3],"unstructured":"unresolved","targets":["method_result:set_trigger#/methods/set_trigger/returns/properties/trigger"]}
}"####,
    }
}
// End source-owned Jev field context.
