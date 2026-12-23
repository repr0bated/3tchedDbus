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
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_99","chunk_sha256":"1bf06a12b03a1a583b15912e99a98fbd27df36babd7d381ab04ab6da13ae6be1","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"c1d8e05f61dc6140ab01c0d95000d67532839b30f8992a4d344bfd7e0d1a567d","unstructured":"yes"} */ /// Agent type identifier.
    #[schemars(
        description = "Agent type identifier",
        extend("x-oscal-subid" = "exp.agent.persona.agent-type.render@v1")
    )]
    pub agent_type: String,

    /* x-3tched-field-context: {"direct_pii":"yes","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_101","chunk_sha256":"d780d76404e8afc068bf26d6a7427d032af2a61e765d07acbb654d11f2e495e1","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"4b9512aa45cf71657ee5f1846a5eb7a4b6fbd7b1901f8e6efb71662dde808416","unstructured":"yes"} */ /// Display name.
    #[schemars(
        description = "Display name",
        extend("x-oscal-subid" = "exp.agent.persona.name.render@v1")
    )]
    pub name: String,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"441992943d10e0904b20e015b0c4602c5b29cc78e77da9dd091e334fb1dc8b93","unstructured":"yes"} */ /// Description of the persona.
    #[schemars(
        description = "Description of the persona",
        extend("x-oscal-subid" = "exp.agent.persona.description.render@v1")
    )]
    pub description: String,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d75826137556d49c057b00868755e7a98167f951cf25cc65aad208189bda179b","unstructured":"unresolved"} */ /// Agent category: execution | persona | orchestration.
    #[schemars(
        description = "Agent category (execution, persona, orchestration)",
        extend("x-oscal-subid" = "exp.agent.persona.category.render@v1")
    )]
    pub category: String,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"777a7c9e3e0532e80435181c8a088a0839edf226b806901a02ebd4890a717cce","unstructured":"yes"} */ /// Supported operations.
    #[serde(default)]
    #[schemars(
        description = "Supported operations",
        extend("x-oscal-subid" = "exp.agent.persona.operations.render@v1")
    )]
    pub operations: Vec<String>,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"147389e7e2dc6345884065b8b6af795e9000f06b43592c9a00908ec3c136189a","unstructured":"yes"} */ /// Per-operation JSON Schemas (input + output).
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c2405f45a53fff1ff2b18bc4d3f0e5b0e3fd5cd466e9c5cfcaaf0ff455cbf086","unstructured":"yes"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"1090781a7a9cfaa832fa99a2f610b897c33f214658806f5eb9358bf6dd585fa8","unstructured":"yes"} */ pub description: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6f2e6f660d80603a15544b36b81612730ee70776fdd7ebcef01da0f991d5bdcc","unstructured":"yes"} */ /// JSON Schema for operation arguments.
    #[schemars(with = "serde_json::Value")]
    pub input_schema: serde_json::Value,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c572476d734ed82c0313322e7c1910954677303ff678957c5f9b18e907d42f74","unstructured":"yes"} */ /// JSON Schema for operation results.
    #[schemars(with = "serde_json::Value")]
    pub output_schema: serde_json::Value,
}

/// Persona catalog live state.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.agent.plugin.persona.schema@v2"))]
#[schemars(extend("x-oscal-category" = "agents"))]
pub struct PersonaState {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"600284d95cbb0bf608fc8709d57cd51bc152e033489e2f28bd34860248101d8f","unstructured":"yes"} */ /// Current status.
    #[schemars(
        description = "Current status",
        extend("x-oscal-subid" = "obs.agent.persona.status.observe@v1")
    )]
    pub status: String,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"fb42faa2a914ed4d47e87815163eebc3863070b8d52f29e9fa0e9e94120e3dbb","unstructured":"no"} */ /// Number of personas in the catalog.
    #[schemars(
        description = "Number of personas in the catalog",
        extend("x-oscal-subid" = "obs.agent.persona.count.observe@v1")
    )]
    pub persona_count: usize,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e7bb3f97d19ea0c34aed496d5aa17139a169c55e4e497a4291853689e638a533","unstructured":"yes"} */ /// Available personas.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"50edbd55e7c69afbdfb7b4c1b563de660277b7c22160e9cb8419c928e2a70c71","unstructured":"yes"} */ /// Agent type to get identity for.
    pub agent_type: String,
}

/// Output for GetIdentity method.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "obs.agent.persona.identity.get.output@v1"))]
pub struct GetIdentityOutput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"8e3a285c982943c7979949d6d06e4e0033e1b42ceb2c1932065617ce049e077d","unstructured":"yes"} */ /// The persona identity, if found.
    pub persona: Option<Persona>,
}

/// Input for SetIdentity method.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "mut.agent.persona.identity.set.input@v1"))]
pub struct SetIdentityInput {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_977a3746f2ab4b789b86d8eb_structured-v3_2","chunk_sha256":"4f3913cbcc77723a7c2393f8d129d45870e230a1f667cfa1b56750fabeef104f","source_sha256":"03b5f397d4b970a7ee33c7c1181f0d9384d24de9ee3cff091ce3aae7215f4364","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/ia/ia-4.md","version_id":"ver_977a3746f2ab4b789b86d8eb"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"d20d6ea5f9cb56e822ff703b80932d68f292d998423136494b1c4af3c2ba7397","unstructured":"yes"} */ /// Agent type to set identity for.
    pub agent_type: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9caa8bf8f0ffb6496c3d8c437357f8bee6ffe60aa347d0c7c465b2ed2d219736","unstructured":"yes"} */ /// New name.
    pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8e3c48524bad8beeb3483f1d8fbb012fddab4efd8ee6bb4f044f1431fe3d284a","unstructured":"yes"} */ /// New description (optional).
    #[serde(default)]
    pub description: Option<String>,
}

/// Input for Authenticate method.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "mut.agent.persona.authenticate.input@v1"))]
pub struct AuthenticateInput {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_35f5eb891275eba8d69849ee_structured-v2_2393","chunk_sha256":"580acf708bb076dfba8836232f4d6d7c1f4cf3be481fc699fccbad334c8e2f8e","source_sha256":"9ada1f640b91072b96ffed1fd469cbef62fab4a4b53817088c603c2a7111f6ff","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_35f5eb891275eba8d69849ee"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"0391becbe001d6debeda3e12fd8705c2fd0c046fede81b0fd18b6edfc819b445","unstructured":"yes"} */ /// Agent type to authenticate.
    pub agent_type: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_5168","chunk_sha256":"48b8bc6b4fc316a132f1e8b4598c56f72fe36b3b29e5716bdd86a7c2a679be63","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"yes","semantic_role":"credential","source_fingerprint":"549cbc3d89ed8ef4ad1e233d03e25a33a12b0b6a435469f565c80b6a65bc55ac","unstructured":"yes"} */ /// Credentials map.
    pub credentials: std::collections::HashMap<String, String>,
}

/// Output for Authenticate method.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "obs.agent.persona.authenticate.output@v1"))]
pub struct AuthenticateOutput {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_5198","chunk_sha256":"6a023629a57e31b3a1c1f75cb583d5f993b0d3d0417dab1ca60c3f4cdc11b4a0","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"outcome","source_fingerprint":"056d352cb25ff472e66b9e58d90b5bd2d555a403b91927724371c1bb88de1fac","unstructured":"no"} */ /// Whether authentication succeeded.
    pub authenticated: bool,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_5198","chunk_sha256":"6a023629a57e31b3a1c1f75cb583d5f993b0d3d0417dab1ca60c3f4cdc11b4a0","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"yes","semantic_role":"credential","source_fingerprint":"3a4e390c82c749b55fa4285ce57d03ffeb6994d7811448a6e5970008afb6ccb6","unstructured":"yes"} */ /// Auth token, if successful.
    #[serde(default)]
    pub token: Option<String>,
}

/// Input for Execute — run a catalog agent operation.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "mut.agent.persona.execute.input@v1"))]
pub struct ExecuteInput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3dd1938922e27659644f5c4b4685bd7202d1ad865a7e1605326e03586246c1e2","unstructured":"yes"} */ /// Agent type from the catalog (e.g. rust-pro, memory).
    pub agent_type: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"ai_agent","evidence":[{"chunk_id":"chk_ver_e8e7ad253323db5b3b6d5249_structured-v3_3","chunk_sha256":"943cc430c0bb0c6ac7d22f3f0e175946a4217f5b47680ee43362428dea8a6fee","source_sha256":"318d7494e4cf7ec81d0648f7d229174c0df6985866cfb2032abdf37adad7bc24","source_uri":"https://raw.githubusercontent.com/oscal-compass/agentic-agile-authoring/bc0883cafab6067c25e05b65570c367a464c0e08/docs/architecture.md","version_id":"ver_e8e7ad253323db5b3b6d5249"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"action","source_fingerprint":"4b570cf24095b9c39a50f2b38f79d1f2271cb2da64a040a171d09c0974e550fb","unstructured":"yes"} */ /// Operation name advertised by that agent.
    pub operation: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"610edb183a74205f512e2f07a57751ee756ac1f2e82ef44497510708daa9d881","unstructured":"yes"} */ /// Optional working path.
    #[serde(default)]
    pub path: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"c706c54dceff49d9d1f0bb6e7e832d658966fe46736714fcbeeaa0253499e459","unstructured":"yes"} */ /// Free-form query (persona agents).
    #[serde(default)]
    pub query: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6516b38598106c4274d08aca4f2c713cfd9d844918587e381d298986dfcb18d3","unstructured":"yes"} */ /// Operation arguments object.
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
"group#c1d8e05f61dc6140ab01c0d95000d67532839b30f8992a4d344bfd7e0d1a567d":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_99","chunk_sha256":"1bf06a12b03a1a583b15912e99a98fbd27df36babd7d381ab04ab6da13ae6be1","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"c1d8e05f61dc6140ab01c0d95000d67532839b30f8992a4d344bfd7e0d1a567d","unstructured":"yes","targets":["method_result:get_identity#/methods/get_identity/returns/$defs/Persona/properties/agent_type","state#/fields/personas/field_type/array/object/agent_type"]},
"group#4b9512aa45cf71657ee5f1846a5eb7a4b6fbd7b1901f8e6efb71662dde808416":{"direct_pii":"yes","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_101","chunk_sha256":"d780d76404e8afc068bf26d6a7427d032af2a61e765d07acbb654d11f2e495e1","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"4b9512aa45cf71657ee5f1846a5eb7a4b6fbd7b1901f8e6efb71662dde808416","unstructured":"yes","targets":["method_result:get_identity#/methods/get_identity/returns/$defs/Persona/properties/name","state#/fields/personas/field_type/array/object/name"]},
"group#441992943d10e0904b20e015b0c4602c5b29cc78e77da9dd091e334fb1dc8b93":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"441992943d10e0904b20e015b0c4602c5b29cc78e77da9dd091e334fb1dc8b93","unstructured":"yes","targets":["method_result:get_identity#/methods/get_identity/returns/$defs/Persona/properties/description","state#/fields/personas/field_type/array/object/description"]},
"group#d75826137556d49c057b00868755e7a98167f951cf25cc65aad208189bda179b":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d75826137556d49c057b00868755e7a98167f951cf25cc65aad208189bda179b","unstructured":"unresolved","targets":["method_result:get_identity#/methods/get_identity/returns/$defs/Persona/properties/category"]},
"group#777a7c9e3e0532e80435181c8a088a0839edf226b806901a02ebd4890a717cce":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"777a7c9e3e0532e80435181c8a088a0839edf226b806901a02ebd4890a717cce","unstructured":"yes","targets":["method_result:get_identity#/methods/get_identity/returns/$defs/Persona/properties/operations","state#/fields/personas/field_type/array/object/operations"]},
"group#147389e7e2dc6345884065b8b6af795e9000f06b43592c9a00908ec3c136189a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"147389e7e2dc6345884065b8b6af795e9000f06b43592c9a00908ec3c136189a","unstructured":"yes","targets":["method_result:get_identity#/methods/get_identity/returns/$defs/Persona/properties/operation_schemas"]},
"group#c2405f45a53fff1ff2b18bc4d3f0e5b0e3fd5cd466e9c5cfcaaf0ff455cbf086":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c2405f45a53fff1ff2b18bc4d3f0e5b0e3fd5cd466e9c5cfcaaf0ff455cbf086","unstructured":"yes","targets":["method_result:get_identity#/methods/get_identity/returns/$defs/PersonaOperationSchema/properties/name"]},
"group#1090781a7a9cfaa832fa99a2f610b897c33f214658806f5eb9358bf6dd585fa8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"1090781a7a9cfaa832fa99a2f610b897c33f214658806f5eb9358bf6dd585fa8","unstructured":"yes","targets":["method_result:get_identity#/methods/get_identity/returns/$defs/PersonaOperationSchema/properties/description"]},
"group#6f2e6f660d80603a15544b36b81612730ee70776fdd7ebcef01da0f991d5bdcc":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6f2e6f660d80603a15544b36b81612730ee70776fdd7ebcef01da0f991d5bdcc","unstructured":"yes","targets":["method_result:get_identity#/methods/get_identity/returns/$defs/PersonaOperationSchema/properties/input_schema","state#/fields/personas/field_type/array/object/operation_schemas/field_type/array/object/input_schema"]},
"group#c572476d734ed82c0313322e7c1910954677303ff678957c5f9b18e907d42f74":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c572476d734ed82c0313322e7c1910954677303ff678957c5f9b18e907d42f74","unstructured":"yes","targets":["method_result:get_identity#/methods/get_identity/returns/$defs/PersonaOperationSchema/properties/output_schema","state#/fields/personas/field_type/array/object/operation_schemas/field_type/array/object/output_schema"]},
"group#600284d95cbb0bf608fc8709d57cd51bc152e033489e2f28bd34860248101d8f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"600284d95cbb0bf608fc8709d57cd51bc152e033489e2f28bd34860248101d8f","unstructured":"yes","targets":["state#/fields/status"]},
"group#fb42faa2a914ed4d47e87815163eebc3863070b8d52f29e9fa0e9e94120e3dbb":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"fb42faa2a914ed4d47e87815163eebc3863070b8d52f29e9fa0e9e94120e3dbb","unstructured":"no","targets":["state#/fields/persona_count"]},
"group#e7bb3f97d19ea0c34aed496d5aa17139a169c55e4e497a4291853689e638a533":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e7bb3f97d19ea0c34aed496d5aa17139a169c55e4e497a4291853689e638a533","unstructured":"yes","targets":["state#/fields/personas"]},
"group#50edbd55e7c69afbdfb7b4c1b563de660277b7c22160e9cb8419c928e2a70c71":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"50edbd55e7c69afbdfb7b4c1b563de660277b7c22160e9cb8419c928e2a70c71","unstructured":"yes","targets":["method_input:get_identity#/methods/get_identity/args/properties/agent_type"]},
"group#8e3a285c982943c7979949d6d06e4e0033e1b42ceb2c1932065617ce049e077d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"8e3a285c982943c7979949d6d06e4e0033e1b42ceb2c1932065617ce049e077d","unstructured":"yes","targets":["method_result:get_identity#/methods/get_identity/returns/properties/persona"]},
"group#d20d6ea5f9cb56e822ff703b80932d68f292d998423136494b1c4af3c2ba7397":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_977a3746f2ab4b789b86d8eb_structured-v3_2","chunk_sha256":"4f3913cbcc77723a7c2393f8d129d45870e230a1f667cfa1b56750fabeef104f","source_sha256":"03b5f397d4b970a7ee33c7c1181f0d9384d24de9ee3cff091ce3aae7215f4364","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/ia/ia-4.md","version_id":"ver_977a3746f2ab4b789b86d8eb"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"d20d6ea5f9cb56e822ff703b80932d68f292d998423136494b1c4af3c2ba7397","unstructured":"yes","targets":["method_input:set_identity#/methods/set_identity/args/properties/agent_type"]},
"group#9caa8bf8f0ffb6496c3d8c437357f8bee6ffe60aa347d0c7c465b2ed2d219736":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9caa8bf8f0ffb6496c3d8c437357f8bee6ffe60aa347d0c7c465b2ed2d219736","unstructured":"yes","targets":["method_input:set_identity#/methods/set_identity/args/properties/name"]},
"group#8e3c48524bad8beeb3483f1d8fbb012fddab4efd8ee6bb4f044f1431fe3d284a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8e3c48524bad8beeb3483f1d8fbb012fddab4efd8ee6bb4f044f1431fe3d284a","unstructured":"yes","targets":["method_input:set_identity#/methods/set_identity/args/properties/description"]},
"group#0391becbe001d6debeda3e12fd8705c2fd0c046fede81b0fd18b6edfc819b445":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_35f5eb891275eba8d69849ee_structured-v2_2393","chunk_sha256":"580acf708bb076dfba8836232f4d6d7c1f4cf3be481fc699fccbad334c8e2f8e","source_sha256":"9ada1f640b91072b96ffed1fd469cbef62fab4a4b53817088c603c2a7111f6ff","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_35f5eb891275eba8d69849ee"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"0391becbe001d6debeda3e12fd8705c2fd0c046fede81b0fd18b6edfc819b445","unstructured":"yes","targets":["method_input:authenticate#/methods/authenticate/args/properties/agent_type"]},
"group#549cbc3d89ed8ef4ad1e233d03e25a33a12b0b6a435469f565c80b6a65bc55ac":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_5168","chunk_sha256":"48b8bc6b4fc316a132f1e8b4598c56f72fe36b3b29e5716bdd86a7c2a679be63","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"yes","semantic_role":"credential","source_fingerprint":"549cbc3d89ed8ef4ad1e233d03e25a33a12b0b6a435469f565c80b6a65bc55ac","unstructured":"yes","targets":["method_input:authenticate#/methods/authenticate/args/properties/credentials"]},
"group#056d352cb25ff472e66b9e58d90b5bd2d555a403b91927724371c1bb88de1fac":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_5198","chunk_sha256":"6a023629a57e31b3a1c1f75cb583d5f993b0d3d0417dab1ca60c3f4cdc11b4a0","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"outcome","source_fingerprint":"056d352cb25ff472e66b9e58d90b5bd2d555a403b91927724371c1bb88de1fac","unstructured":"no","targets":["method_result:authenticate#/methods/authenticate/returns/properties/authenticated"]},
"group#3a4e390c82c749b55fa4285ce57d03ffeb6994d7811448a6e5970008afb6ccb6":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_5198","chunk_sha256":"6a023629a57e31b3a1c1f75cb583d5f993b0d3d0417dab1ca60c3f4cdc11b4a0","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"yes","semantic_role":"credential","source_fingerprint":"3a4e390c82c749b55fa4285ce57d03ffeb6994d7811448a6e5970008afb6ccb6","unstructured":"yes","targets":["method_result:authenticate#/methods/authenticate/returns/properties/token"]},
"group#3dd1938922e27659644f5c4b4685bd7202d1ad865a7e1605326e03586246c1e2":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3dd1938922e27659644f5c4b4685bd7202d1ad865a7e1605326e03586246c1e2","unstructured":"yes","targets":["method_input:execute#/methods/execute/args/properties/agent_type"]},
"group#4b570cf24095b9c39a50f2b38f79d1f2271cb2da64a040a171d09c0974e550fb":{"direct_pii":"no","domain":"ai_agent","evidence":[{"chunk_id":"chk_ver_e8e7ad253323db5b3b6d5249_structured-v3_3","chunk_sha256":"943cc430c0bb0c6ac7d22f3f0e175946a4217f5b47680ee43362428dea8a6fee","source_sha256":"318d7494e4cf7ec81d0648f7d229174c0df6985866cfb2032abdf37adad7bc24","source_uri":"https://raw.githubusercontent.com/oscal-compass/agentic-agile-authoring/bc0883cafab6067c25e05b65570c367a464c0e08/docs/architecture.md","version_id":"ver_e8e7ad253323db5b3b6d5249"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"action","source_fingerprint":"4b570cf24095b9c39a50f2b38f79d1f2271cb2da64a040a171d09c0974e550fb","unstructured":"yes","targets":["method_input:execute#/methods/execute/args/properties/operation"]},
"group#610edb183a74205f512e2f07a57751ee756ac1f2e82ef44497510708daa9d881":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"610edb183a74205f512e2f07a57751ee756ac1f2e82ef44497510708daa9d881","unstructured":"yes","targets":["method_input:execute#/methods/execute/args/properties/path"]},
"group#c706c54dceff49d9d1f0bb6e7e832d658966fe46736714fcbeeaa0253499e459":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"c706c54dceff49d9d1f0bb6e7e832d658966fe46736714fcbeeaa0253499e459","unstructured":"yes","targets":["method_input:execute#/methods/execute/args/properties/query"]},
"group#6516b38598106c4274d08aca4f2c713cfd9d844918587e381d298986dfcb18d3":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6516b38598106c4274d08aca4f2c713cfd9d844918587e381d298986dfcb18d3","unstructured":"yes","targets":["method_input:execute#/methods/execute/args/properties/args"]},
"group#4344fc21a4c6043af9cea764c4e5077c4b1865a5827143aefb3191443e57c20b":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4344fc21a4c6043af9cea764c4e5077c4b1865a5827143aefb3191443e57c20b","unstructured":"yes","targets":["state#/fields/personas/field_type/array"]},
"group#646e88cf86ebf8248f94a6b66947f5a7dd15cbcf9b66ab8f0bdc3543c1318014":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"646e88cf86ebf8248f94a6b66947f5a7dd15cbcf9b66ab8f0bdc3543c1318014","unstructured":"yes","targets":["state#/fields/personas/field_type/array/object/category"]},
"group#824175f1262d887f40aa86adb502492f358cdc459dc945fd9e74906687f6cfa2":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"824175f1262d887f40aa86adb502492f358cdc459dc945fd9e74906687f6cfa2","unstructured":"yes","targets":["state#/fields/personas/field_type/array/object/operation_schemas"]},
"group#800722d119872b44adb435cec69eb9054b7884bec219915d4dc3e1cd146653d8":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"800722d119872b44adb435cec69eb9054b7884bec219915d4dc3e1cd146653d8","unstructured":"yes","targets":["state#/fields/personas/field_type/array/object/operation_schemas/field_type/array"]},
"group#e306d691c80188da4c3b6db9a67d08b30784d35e456e2e69ea841f8cac786691":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"e306d691c80188da4c3b6db9a67d08b30784d35e456e2e69ea841f8cac786691","unstructured":"yes","targets":["state#/fields/personas/field_type/array/object/operation_schemas/field_type/array/object/description"]},
"group#9004926090e5fd18b71204d877b6f5463cde27ee1dcc8491a7cf169c8dfb7a34":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9004926090e5fd18b71204d877b6f5463cde27ee1dcc8491a7cf169c8dfb7a34","unstructured":"yes","targets":["state#/fields/personas/field_type/array/object/operation_schemas/field_type/array/object/name"]},
"group#fa6a4f56d54f231d48c8e0186379eba55b915f075732dbb5fa85fb1b16738663":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"fa6a4f56d54f231d48c8e0186379eba55b915f075732dbb5fa85fb1b16738663","unstructured":"yes","targets":["state#/fields/personas/field_type/array/object/operations/field_type/array"]},
"group#9c8e02bda654c19f8169e08ba6e27a7b24aa332ddd237bbe5ea11f8259a3b587":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_5119","chunk_sha256":"65ecae594460921453e2ea33be2a97a5bdbdf9267eeaa6fd6351b4091ff574ae","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"yes","semantic_role":"unresolved","source_fingerprint":"9c8e02bda654c19f8169e08ba6e27a7b24aa332ddd237bbe5ea11f8259a3b587","unstructured":"yes","targets":["method_input:authenticate#/methods/authenticate/args"]},
"group#ffd68610d491a192d1ff7414e9ff48b42054ab3fdc7db1dd6771d08c5cc78626":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_bf9e4a606076a9a6ab379d78_structured-v2_2795","chunk_sha256":"f37af1a0937fc3b591bdaa6a0227c0ec4b5a0350cc921cb5ec08cfb9dd748472","source_sha256":"a408708dcc11c864ebf98e8df9f64c07e0daf778e33f8bd71b40120da3db6a96","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_bf9e4a606076a9a6ab379d78"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"yes","semantic_role":"credential","source_fingerprint":"ffd68610d491a192d1ff7414e9ff48b42054ab3fdc7db1dd6771d08c5cc78626","unstructured":"yes","targets":["method_input:authenticate#/methods/authenticate/args/properties/credentials/additionalProperties"]},
"group#d9623b717531ce3b9d29b815fdbf0d52dc2356def507cf0fc6ceb23c2a40d75e":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d9623b717531ce3b9d29b815fdbf0d52dc2356def507cf0fc6ceb23c2a40d75e","unstructured":"yes","targets":["method_result:authenticate#/methods/authenticate/returns"]},
"group#c6fe3f3db88afc7ce1a80c692cc8891a33577bbfcd07a13b97285bf9929a16c4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c6fe3f3db88afc7ce1a80c692cc8891a33577bbfcd07a13b97285bf9929a16c4","unstructured":"unresolved","targets":["method_input:delete_trigger#/methods/delete_trigger/args"]},
"group#783d00c82c66efc08f1d02177ecc92552fbd10051b129b15029af069b7c29af4":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"783d00c82c66efc08f1d02177ecc92552fbd10051b129b15029af069b7c29af4","unstructured":"no","targets":["method_input:delete_trigger#/methods/delete_trigger/args/additionalProperties"]},
"group#afc18fe66106380ef20dbc55aafd347bc821d3d5c1715051bcd08721fa8a530f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"afc18fe66106380ef20dbc55aafd347bc821d3d5c1715051bcd08721fa8a530f","unstructured":"no","targets":["method_input:delete_trigger#/methods/delete_trigger/args/properties/expected_revision"]},
"group#6139a2956e488e153bfe515dd80fbee1dc800beef4c0f3886c1b52f2ac03f056":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6139a2956e488e153bfe515dd80fbee1dc800beef4c0f3886c1b52f2ac03f056","unstructured":"yes","targets":["method_input:delete_trigger#/methods/delete_trigger/args/properties/trigger_id"]},
"group#85d53ad5d4cad59ee32c84f0167238de2a8aa4f90b4fbdac49cf07147c2b822b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"85d53ad5d4cad59ee32c84f0167238de2a8aa4f90b4fbdac49cf07147c2b822b","unstructured":"unresolved","targets":["method_result:delete_trigger#/methods/delete_trigger/returns"]},
"group#32130d2536548589731c6190b3c45c039399f162da6acbae0d7041cafbe6e50f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"32130d2536548589731c6190b3c45c039399f162da6acbae0d7041cafbe6e50f","unstructured":"no","targets":["method_result:delete_trigger#/methods/delete_trigger/returns/additionalProperties"]},
"group#9e79b1b6b654bbc0fca19ab3b06623407bdd8f85f0d4e16930c5be1bbb33ce96":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"9e79b1b6b654bbc0fca19ab3b06623407bdd8f85f0d4e16930c5be1bbb33ce96","unstructured":"no","targets":["method_result:delete_trigger#/methods/delete_trigger/returns/properties/deleted"]},
"group#c9113340ff85e8031cd6d0334515032fd211edf0bec5ac970617b5ee062adb49":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c9113340ff85e8031cd6d0334515032fd211edf0bec5ac970617b5ee062adb49","unstructured":"no","targets":["method_result:delete_trigger#/methods/delete_trigger/returns/properties/revision"]},
"group#c82971eefc93b7e2ea0fa026765f4bd1a56cb9bbb64b6031546eb89b54f3a91e":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c82971eefc93b7e2ea0fa026765f4bd1a56cb9bbb64b6031546eb89b54f3a91e","unstructured":"yes","targets":["method_input:execute#/methods/execute/args"]},
"group#593729748e15009d0be2b523644c2788b7c266236fe836d51e4b2a59ab245e9c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"593729748e15009d0be2b523644c2788b7c266236fe836d51e4b2a59ab245e9c","unstructured":"yes","targets":["method_result:execute#/methods/execute/returns"]},
"group#23de879db89b31c50aa59d481de37e9b26009eb241c0036498110b79b925ea26":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"23de879db89b31c50aa59d481de37e9b26009eb241c0036498110b79b925ea26","unstructured":"yes","targets":["method_result:execute#/methods/execute/returns/properties/agent_type"]},
"group#ce2487088126b2f235f08b278b16ff2bad9a597163943eb92b53085f8d3aa630":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"ce2487088126b2f235f08b278b16ff2bad9a597163943eb92b53085f8d3aa630","unstructured":"yes","targets":["method_result:execute#/methods/execute/returns/properties/data"]},
"group#ed43e302322b74508fa3ff2eeea982b8337c05f620509aaacb6992cd072b9577":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"ed43e302322b74508fa3ff2eeea982b8337c05f620509aaacb6992cd072b9577","unstructured":"yes","targets":["method_result:execute#/methods/execute/returns/properties/message"]},
"group#8a1648280ac3ab0a818b74686a094fd52209416e659034485f619d7cb8c1adfb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8a1648280ac3ab0a818b74686a094fd52209416e659034485f619d7cb8c1adfb","unstructured":"yes","targets":["method_result:execute#/methods/execute/returns/properties/metadata"]},
"group#cef90fa60b1e98732235a1d8e38fa95ba3bf5123171515d49d4b11761d9be1f4":{"direct_pii":"no","domain":"audit","evidence":[{"chunk_id":"chk_ver_e823fd303d024a79cf4c1bfb_structured-v3_350","chunk_sha256":"ccc411ab7f3ec54d5f14f51f3ef9f788a41a8681e93c7c27bd2c414b5ad3fe83","source_sha256":"fd68bad4c1fee98dd1b2511884b585fb1f14265d4c5693d0492a25dd66e73dde","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-171/rev3/json/NIST_SP800-171_rev3_catalog.json","version_id":"ver_e823fd303d024a79cf4c1bfb"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"action","source_fingerprint":"cef90fa60b1e98732235a1d8e38fa95ba3bf5123171515d49d4b11761d9be1f4","unstructured":"yes","targets":["method_result:execute#/methods/execute/returns/properties/operation"]},
"group#e04cd97d0a41b47a53eee1d08152b0957819e84f32ab2857c02fc93597cce0c6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"e04cd97d0a41b47a53eee1d08152b0957819e84f32ab2857c02fc93597cce0c6","unstructured":"no","targets":["method_result:execute#/methods/execute/returns/properties/success"]},
"group#0bedc4581713da9d9877319c623cf80896398d7f7ede624e381cd1e972b62397":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0bedc4581713da9d9877319c623cf80896398d7f7ede624e381cd1e972b62397","unstructured":"yes","targets":["method_input:get_identity#/methods/get_identity/args"]},
"group#1591b9ce5a7b9fa341023d4f5444545bf60ec3e46aaee423e641c3e1014c50dd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1591b9ce5a7b9fa341023d4f5444545bf60ec3e46aaee423e641c3e1014c50dd","unstructured":"yes","targets":["method_result:get_identity#/methods/get_identity/returns"]},
"group#246e9624aed8b5ebc30c5a9c07db9074560192b48616a6bb8680dfdfef066cf2":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"246e9624aed8b5ebc30c5a9c07db9074560192b48616a6bb8680dfdfef066cf2","unstructured":"yes","targets":["method_result:get_identity#/methods/get_identity/returns/$defs/Persona"]},
"group#f70460ce4b7084700cf84873c5025bd9060a3459b919d28ff69be64b8cb8955f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f70460ce4b7084700cf84873c5025bd9060a3459b919d28ff69be64b8cb8955f","unstructured":"yes","targets":["method_result:get_identity#/methods/get_identity/returns/$defs/Persona/properties/operation_schemas/items"]},
"group#1a942b3de7531b384c8d5f75fa79474c8935d721cbd336ea841acbee59f2e413":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"1a942b3de7531b384c8d5f75fa79474c8935d721cbd336ea841acbee59f2e413","unstructured":"yes","targets":["method_result:get_identity#/methods/get_identity/returns/$defs/Persona/properties/operations/items"]},
"group#e7b3c461f62d6242d48a026b5810718f30e1327c374c63243063448fa5b8d0d4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e7b3c461f62d6242d48a026b5810718f30e1327c374c63243063448fa5b8d0d4","unstructured":"yes","targets":["method_result:get_identity#/methods/get_identity/returns/$defs/PersonaOperationSchema"]},
"group#f0e4f55d4492ad966404590910054ffc98744b3916053d666852d564f06cd60a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f0e4f55d4492ad966404590910054ffc98744b3916053d666852d564f06cd60a","unstructured":"unresolved","targets":["method_result:get_identity#/methods/get_identity/returns/properties/persona/anyOf/0"]},
"group#b31f152eca821af744e2aa6efc30c23953220245287045bf8e1bdfc0e57d1e6c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b31f152eca821af744e2aa6efc30c23953220245287045bf8e1bdfc0e57d1e6c","unstructured":"no","targets":["method_result:get_identity#/methods/get_identity/returns/properties/persona/anyOf/1"]},
"group#fee2396b218924c24a8a8bc68b2a242048abe0f4d0395a43d506537bb6b86161":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fee2396b218924c24a8a8bc68b2a242048abe0f4d0395a43d506537bb6b86161","unstructured":"unresolved","targets":["method_input:list_triggers#/methods/list_triggers/args"]},
"group#ab0439ad7d48915c27aa96db8cec8f7509e627ac6e0ae577b62629cd731f75f5":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ab0439ad7d48915c27aa96db8cec8f7509e627ac6e0ae577b62629cd731f75f5","unstructured":"no","targets":["method_input:list_triggers#/methods/list_triggers/args/additionalProperties"]},
"group#5daa2b9cfc220ca3c56e9198500c21a9e8b675b168b80233af359df8333de362":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5daa2b9cfc220ca3c56e9198500c21a9e8b675b168b80233af359df8333de362","unstructured":"yes","targets":["method_result:list_triggers#/methods/list_triggers/returns"]},
"group#d78a5be7f413845b9aecfd26e7771aedaf149a2a165be5fbd7b94f2c70896ccd":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d78a5be7f413845b9aecfd26e7771aedaf149a2a165be5fbd7b94f2c70896ccd","unstructured":"yes","targets":["method_input:set_trigger#/methods/set_trigger/args/$defs/AgentTrigger","method_result:list_triggers#/methods/list_triggers/returns/$defs/AgentTrigger","method_result:set_trigger#/methods/set_trigger/returns/$defs/AgentTrigger"]},
"group#7ee88749a115662191960a443450d292a6fe27b00d05ee8f343ccb6ffa388730":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7ee88749a115662191960a443450d292a6fe27b00d05ee8f343ccb6ffa388730","unstructured":"no","targets":["method_input:set_trigger#/methods/set_trigger/args/$defs/AgentTrigger/additionalProperties","method_result:list_triggers#/methods/list_triggers/returns/$defs/AgentTrigger/additionalProperties","method_result:set_trigger#/methods/set_trigger/returns/$defs/AgentTrigger/additionalProperties"]},
"group#004960db467da0c9c0cc3a57f8a0078e99ed7102fbf11cf970a530fa3bb893ae":{"direct_pii":"unresolved","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_b31837cfa6a88670867edd5f_structured-v2_2634","chunk_sha256":"18ab5747cd102821ff2504946af6ac2e7c127b66df382eeb838782f22f600ec8","source_sha256":"2669049c8022811243fab135cc9e807212655386d040219b6d24c501d1573da9","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_b31837cfa6a88670867edd5f"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"004960db467da0c9c0cc3a57f8a0078e99ed7102fbf11cf970a530fa3bb893ae","unstructured":"yes","targets":["method_input:set_trigger#/methods/set_trigger/args/$defs/AgentTrigger/properties/agent_session_id","method_result:list_triggers#/methods/list_triggers/returns/$defs/AgentTrigger/properties/agent_session_id","method_result:set_trigger#/methods/set_trigger/returns/$defs/AgentTrigger/properties/agent_session_id"]},
"group#d1c996ebf328841e3c0d2049cd5fe3c48d0f0e6f9193ca674694eb1d5c0697fd":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"d1c996ebf328841e3c0d2049cd5fe3c48d0f0e6f9193ca674694eb1d5c0697fd","unstructured":"yes","targets":["method_input:set_trigger#/methods/set_trigger/args/$defs/AgentTrigger/properties/allowed_methods","method_result:list_triggers#/methods/list_triggers/returns/$defs/AgentTrigger/properties/allowed_methods","method_result:set_trigger#/methods/set_trigger/returns/$defs/AgentTrigger/properties/allowed_methods"]},
"group#dfab16c34d6877c10e98a1ce05c8e050b8cb26161fca49aadb3eeee38bd83574":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dfab16c34d6877c10e98a1ce05c8e050b8cb26161fca49aadb3eeee38bd83574","unstructured":"yes","targets":["method_input:set_trigger#/methods/set_trigger/args/$defs/AgentTrigger/properties/allowed_methods/items","method_result:list_triggers#/methods/list_triggers/returns/$defs/AgentTrigger/properties/allowed_methods/items","method_result:set_trigger#/methods/set_trigger/returns/$defs/AgentTrigger/properties/allowed_methods/items"]},
"group#7325ffd7276b81e39fc6cf8ed09ed034b96fceab682d2978cfbee7213222a872":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"7325ffd7276b81e39fc6cf8ed09ed034b96fceab682d2978cfbee7213222a872","unstructured":"no","targets":["method_input:set_trigger#/methods/set_trigger/args/$defs/AgentTrigger/properties/enabled","method_result:list_triggers#/methods/list_triggers/returns/$defs/AgentTrigger/properties/enabled","method_result:set_trigger#/methods/set_trigger/returns/$defs/AgentTrigger/properties/enabled"]},
"group#fb6406a37570f250c9b59dde469549594e2b297d4552463bd387e8d3a5decf3a":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fb6406a37570f250c9b59dde469549594e2b297d4552463bd387e8d3a5decf3a","unstructured":"yes","targets":["method_input:set_trigger#/methods/set_trigger/args/$defs/AgentTrigger/properties/instructions","method_result:list_triggers#/methods/list_triggers/returns/$defs/AgentTrigger/properties/instructions","method_result:set_trigger#/methods/set_trigger/returns/$defs/AgentTrigger/properties/instructions"]},
"group#6027f5a628165dc3abb523c1e4246cbc607d7e040ad0707781272e464d2b9cea":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6027f5a628165dc3abb523c1e4246cbc607d7e040ad0707781272e464d2b9cea","unstructured":"no","targets":["method_input:set_trigger#/methods/set_trigger/args/$defs/AgentTrigger/properties/max_actions","method_result:list_triggers#/methods/list_triggers/returns/$defs/AgentTrigger/properties/max_actions","method_result:set_trigger#/methods/set_trigger/returns/$defs/AgentTrigger/properties/max_actions"]},
"group#cc43b05937e0367d4c6ff4be118c44044b2fe7dda7be0425c5ebd4cecbe9425c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cc43b05937e0367d4c6ff4be118c44044b2fe7dda7be0425c5ebd4cecbe9425c","unstructured":"no","targets":["method_input:set_trigger#/methods/set_trigger/args/$defs/AgentTrigger/properties/max_payload_bytes","method_result:list_triggers#/methods/list_triggers/returns/$defs/AgentTrigger/properties/max_payload_bytes","method_result:set_trigger#/methods/set_trigger/returns/$defs/AgentTrigger/properties/max_payload_bytes"]},
"group#4740e937ec10bc6b0e9be8341ed033c263cce6851ec3c508bfdfc156cb9f801a":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_1134","chunk_sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"4740e937ec10bc6b0e9be8341ed033c263cce6851ec3c508bfdfc156cb9f801a","unstructured":"no","targets":["method_input:set_trigger#/methods/set_trigger/args/$defs/AgentTrigger/properties/timeout_ms","method_result:list_triggers#/methods/list_triggers/returns/$defs/AgentTrigger/properties/timeout_ms","method_result:set_trigger#/methods/set_trigger/returns/$defs/AgentTrigger/properties/timeout_ms"]},
"group#16b97c49c7c490f71098f3be854c9b362f31f1eecbe0b9e8d3ae3cbeed2db480":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"16b97c49c7c490f71098f3be854c9b362f31f1eecbe0b9e8d3ae3cbeed2db480","unstructured":"yes","targets":["method_input:set_trigger#/methods/set_trigger/args/$defs/AgentTrigger/properties/topic_filter","method_result:list_triggers#/methods/list_triggers/returns/$defs/AgentTrigger/properties/topic_filter","method_result:set_trigger#/methods/set_trigger/returns/$defs/AgentTrigger/properties/topic_filter"]},
"group#a4f9b395bb41460327032bc33f3385044333c59019b5e129f3b84f3f19906360":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"a4f9b395bb41460327032bc33f3385044333c59019b5e129f3b84f3f19906360","unstructured":"unresolved","targets":["method_input:set_trigger#/methods/set_trigger/args/$defs/AgentTrigger/properties/trigger_id","method_result:list_triggers#/methods/list_triggers/returns/$defs/AgentTrigger/properties/trigger_id","method_result:set_trigger#/methods/set_trigger/returns/$defs/AgentTrigger/properties/trigger_id"]},
"group#5776eba240b7d35f17c0703cb10077651c908f94317f5230856b9febc49359f6":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5776eba240b7d35f17c0703cb10077651c908f94317f5230856b9febc49359f6","unstructured":"no","targets":["method_result:list_triggers#/methods/list_triggers/returns/additionalProperties"]},
"group#2a51364cfb8f10a8ed5924e31a9401fc3ce1127e6881df0a1ce56d2fd5cfe5fb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2a51364cfb8f10a8ed5924e31a9401fc3ce1127e6881df0a1ce56d2fd5cfe5fb","unstructured":"no","targets":["method_result:list_triggers#/methods/list_triggers/returns/properties/revision"]},
"group#c071bbaa1a315fb4913e6c99d2b1c3daecd1dbee3cc07257ca2eb142ab2af586":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c071bbaa1a315fb4913e6c99d2b1c3daecd1dbee3cc07257ca2eb142ab2af586","unstructured":"yes","targets":["method_result:list_triggers#/methods/list_triggers/returns/properties/triggers"]},
"group#b5d89ad0a5e8b9532fc53457990974e32bc4dcf43b84c8bd1ab907559e6d7b6a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b5d89ad0a5e8b9532fc53457990974e32bc4dcf43b84c8bd1ab907559e6d7b6a","unstructured":"unresolved","targets":["method_result:list_triggers#/methods/list_triggers/returns/properties/triggers/items"]},
"group#aa21136a75b64dd65553162d791eba5ba812a7c0c2805bc4640bb7f6999e5150":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"aa21136a75b64dd65553162d791eba5ba812a7c0c2805bc4640bb7f6999e5150","unstructured":"yes","targets":["method_input:set_identity#/methods/set_identity/args"]},
"group#7bfb0fdf9ff2f62a5132283e21f11694e68ba8a4ad0fa40e15e41fe699e3ce00":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7bfb0fdf9ff2f62a5132283e21f11694e68ba8a4ad0fa40e15e41fe699e3ce00","unstructured":"no","targets":["method_result:set_identity#/methods/set_identity/returns"]},
"group#e5d700e550d45aa1aad5f539559a2a1f25d3de970376f3f04ef4c04ca65093b0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"e5d700e550d45aa1aad5f539559a2a1f25d3de970376f3f04ef4c04ca65093b0","unstructured":"no","targets":["method_result:set_identity#/methods/set_identity/returns/properties/success"]},
"group#6746aea46b2191cf741b4fa1f35e6a92b3c9d2c975e6fa0cdf4e739097272a64":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6746aea46b2191cf741b4fa1f35e6a92b3c9d2c975e6fa0cdf4e739097272a64","unstructured":"unresolved","targets":["method_input:set_trigger#/methods/set_trigger/args"]},
"group#e2854b9e15c7000f3815da2a244a93a0d581e17bfae00e685e42bece8b108f5b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e2854b9e15c7000f3815da2a244a93a0d581e17bfae00e685e42bece8b108f5b","unstructured":"no","targets":["method_input:set_trigger#/methods/set_trigger/args/additionalProperties"]},
"group#56c643ebf3f6163abc8a10aae11c38eff1490a3c9c7e108f12a35314cec4ceec":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"56c643ebf3f6163abc8a10aae11c38eff1490a3c9c7e108f12a35314cec4ceec","unstructured":"no","targets":["method_input:set_trigger#/methods/set_trigger/args/properties/expected_revision"]},
"group#f72b3d68b9bee7061ff267674a6a9c99db1345c204c3c182fc12f42e4074f877":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f72b3d68b9bee7061ff267674a6a9c99db1345c204c3c182fc12f42e4074f877","unstructured":"unresolved","targets":["method_input:set_trigger#/methods/set_trigger/args/properties/trigger"]},
"group#355f651ea994a182e9051e10bf20a790dbde3564837fe22a27958d9a64ac8035":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"355f651ea994a182e9051e10bf20a790dbde3564837fe22a27958d9a64ac8035","unstructured":"unresolved","targets":["method_result:set_trigger#/methods/set_trigger/returns"]},
"group#32b37e3619d42979a1d6c6effddaed4a509430c8416c2ef9b495b96c59c881f4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"32b37e3619d42979a1d6c6effddaed4a509430c8416c2ef9b495b96c59c881f4","unstructured":"no","targets":["method_result:set_trigger#/methods/set_trigger/returns/additionalProperties"]},
"group#c1029d284ca7ca4d5ade010b3440a1a20a1f83fd27e479e5b6e26a71cfe1ab38":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"c1029d284ca7ca4d5ade010b3440a1a20a1f83fd27e479e5b6e26a71cfe1ab38","unstructured":"no","targets":["method_result:set_trigger#/methods/set_trigger/returns/properties/created"]},
"group#f0913a045c67d1246a43219aedc4e082f9778d37e889f4b26c105f7194557a56":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f0913a045c67d1246a43219aedc4e082f9778d37e889f4b26c105f7194557a56","unstructured":"no","targets":["method_result:set_trigger#/methods/set_trigger/returns/properties/revision"]},
"group#5eb606bdd50ecc6c153c93fbd200a9b09466cb494dd567ce7fd6feae6897607d":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5eb606bdd50ecc6c153c93fbd200a9b09466cb494dd567ce7fd6feae6897607d","unstructured":"unresolved","targets":["method_result:set_trigger#/methods/set_trigger/returns/properties/trigger"]}
}"####,
    }
}
// End source-owned Jev field context.
