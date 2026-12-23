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
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_99","chunk_sha256":"1bf06a12b03a1a583b15912e99a98fbd27df36babd7d381ab04ab6da13ae6be1","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":620,"context":"identity_access","pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"58250a871059da9ad11bb810f9ccff09f75a0aa4d3c1c732e0eea3b51d881507","unstructured":"yes"} */ /// Agent type identifier.
    #[schemars(
        description = "Agent type identifier",
        extend("x-oscal-subid" = "exp.agent.persona.agent-type.render@v1")
    )]
    pub agent_type: String,

    /* x-3tched-field-context: {"direct_pii":"yes","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_101","chunk_sha256":"d780d76404e8afc068bf26d6a7427d032af2a61e765d07acbb654d11f2e495e1","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":570,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"b8a7a78c2fd06b4dc426cce482672072d9c085b6d50e1e6e39f8be300e908126","unstructured":"yes"} */ /// Display name.
    #[schemars(
        description = "Display name",
        extend("x-oscal-subid" = "exp.agent.persona.name.render@v1")
    )]
    pub name: String,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"identity_access","ip":[30,970],"pii":[210,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"1184a8b68b8fe303f2581b098d4527f2748f9a54b23c1cdff091b2825a4a833f","unstructured":"yes"} */ /// Description of the persona.
    #[schemars(
        description = "Description of the persona",
        extend("x-oscal-subid" = "exp.agent.persona.description.render@v1")
    )]
    pub description: String,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"code_schema","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8c58109fcac1126c3f5d0e0d0109b45a769cfd92fd97b9ab291c8fc01ff1b462","unstructured":"unresolved"} */ /// Agent category: execution | persona | orchestration.
    #[schemars(
        description = "Agent category (execution, persona, orchestration)",
        extend("x-oscal-subid" = "exp.agent.persona.category.render@v1")
    )]
    pub category: String,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"code_schema","ip":[50,960],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"454a46325e7f050d68b29c67ae18363f24ca4e752cee433934d6242dd61a1b73","unstructured":"yes"} */ /// Supported operations.
    #[serde(default)]
    #[schemars(
        description = "Supported operations",
        extend("x-oscal-subid" = "exp.agent.persona.operations.render@v1")
    )]
    pub operations: Vec<String>,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"code_schema","ip":[60,950],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ad1672bde6ff27837ca2ca47736b36aa753837f5989fe37f1b9847f904ca56ca","unstructured":"yes"} */ /// Per-operation JSON Schemas (input + output).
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"code_schema","ip":[50,960],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7077f5f5042bf555b547c028c0dfdd86e0cc3a1a4785a59357da89d5cde67133","unstructured":"yes"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"code_schema","ip":[50,960],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"28a2e29a6125c9c226eb93cb0bd3a9325bfc12ccdb978a8e7586ddf7783047d4","unstructured":"yes"} */ pub description: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"code_schema","ip":[90,910],"pii":[220,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a2fd14bd1f78a105dc966174dedd57481ff90246f8e065832cb9604e5cad160c","unstructured":"yes"} */ /// JSON Schema for operation arguments.
    #[schemars(with = "serde_json::Value")]
    pub input_schema: serde_json::Value,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"code_schema","ip":[110,900],"pii":[180,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9924d1d7f4890692d6e1cf7f39456f928e66872de1baf5ff9b34a11cd90eaa90","unstructured":"yes"} */ /// JSON Schema for operation results.
    #[schemars(with = "serde_json::Value")]
    pub output_schema: serde_json::Value,
}

/// Persona catalog live state.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.agent.plugin.persona.schema@v2"))]
#[schemars(extend("x-oscal-category" = "agents"))]
pub struct PersonaState {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"application_component","ip":[20,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"2a72854fa41448ce5e9b9b98552ef117cac649c71c12805b589321b3d564acc2","unstructured":"yes"} */ /// Current status.
    #[schemars(
        description = "Current status",
        extend("x-oscal-subid" = "obs.agent.persona.status.observe@v1")
    )]
    pub status: String,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"structural_metadata","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"7a7408d07b324d92bc1ecab54b7533bb864a8f775b5339a28b303dfa0127c550","unstructured":"no"} */ /// Number of personas in the catalog.
    #[schemars(
        description = "Number of personas in the catalog",
        extend("x-oscal-subid" = "obs.agent.persona.count.observe@v1")
    )]
    pub persona_count: usize,

    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"application_component","ip":[80,930],"pii":[260,740]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d7b9e404b38904a6862811bf330dd84efeb7d8fbe2e697c64227488c57e73a02","unstructured":"yes"} */ /// Available personas.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"identity_access","ip":[20,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ea197be0ac05fa937ef3e2e16260e56fa82c334c1075f6a8cb92508057a4032d","unstructured":"yes"} */ /// Agent type to get identity for.
    pub agent_type: String,
}

/// Output for GetIdentity method.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "obs.agent.persona.identity.get.output@v1"))]
pub struct GetIdentityOutput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"identity_access","ip":[40,960],"pii":[450,570]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"b1187b26ed2573099eba4e4383614c87352f3e1e2cfb348fdfd447cb8f71e873","unstructured":"yes"} */ /// The persona identity, if found.
    pub persona: Option<Persona>,
}

/// Input for SetIdentity method.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "mut.agent.persona.identity.set.input@v1"))]
pub struct SetIdentityInput {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_977a3746f2ab4b789b86d8eb_structured-v3_2","chunk_sha256":"4f3913cbcc77723a7c2393f8d129d45870e230a1f667cfa1b56750fabeef104f","source_sha256":"03b5f397d4b970a7ee33c7c1181f0d9384d24de9ee3cff091ce3aae7215f4364","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/ia/ia-4.md","version_id":"ver_977a3746f2ab4b789b86d8eb"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":780,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"834eabf2152744ba9a2066ad1f641557efb83287a53441b450acd4568a3f5c97","unstructured":"yes"} */ /// Agent type to set identity for.
    pub agent_type: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"identity_access","ip":[40,960],"pii":[630,540]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8a731992919d6a2c825bb0a5235df7867718fdb0e32bb6830ed1800e550d7461","unstructured":"yes"} */ /// New name.
    pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"identity_access","ip":[40,960],"pii":[420,580]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"02056105273eac88c554b977425e8ce0136712945481dc25be90e8a4796fed06","unstructured":"yes"} */ /// New description (optional).
    #[serde(default)]
    pub description: Option<String>,
}

/// Input for Authenticate method.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "mut.agent.persona.authenticate.input@v1"))]
pub struct AuthenticateInput {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_35f5eb891275eba8d69849ee_structured-v2_2393","chunk_sha256":"580acf708bb076dfba8836232f4d6d7c1f4cf3be481fc699fccbad334c8e2f8e","source_sha256":"9ada1f640b91072b96ffed1fd469cbef62fab4a4b53817088c603c2a7111f6ff","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_35f5eb891275eba8d69849ee"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":960,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"af108ed3d2be60ed27dc9d82fbdf3b6fc71ba431bc99200f6c06d5c3cafd4471","unstructured":"yes"} */ /// Agent type to authenticate.
    pub agent_type: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_5168","chunk_sha256":"48b8bc6b4fc316a132f1e8b4598c56f72fe36b3b29e5716bdd86a7c2a679be63","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"identity_access","pii":[640,590]},"rubric":"field-context-grounded-v3-shared","secret":"yes","semantic_role":"credential","source_fingerprint":"bd88918fb07d8f5611ffd0722384058053a5f9d9666226e89bab583fe014b395","unstructured":"yes"} */ /// Credentials map.
    pub credentials: std::collections::HashMap<String, String>,
}

/// Output for Authenticate method.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "obs.agent.persona.authenticate.output@v1"))]
pub struct AuthenticateOutput {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_5198","chunk_sha256":"6a023629a57e31b3a1c1f75cb583d5f993b0d3d0417dab1ca60c3f4cdc11b4a0","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"outcome","source_fingerprint":"056d352cb25ff472e66b9e58d90b5bd2d555a403b91927724371c1bb88de1fac","unstructured":"no"} */ /// Whether authentication succeeded.
    pub authenticated: bool,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_5198","chunk_sha256":"6a023629a57e31b3a1c1f75cb583d5f993b0d3d0417dab1ca60c3f4cdc11b4a0","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"yes","semantic_role":"credential","source_fingerprint":"4cbb5e146ea9f2a91355dcd4a71f6cf4f060c6b66b7c8bed9cc5de36b12a0fbe","unstructured":"yes"} */ /// Auth token, if successful.
    #[serde(default)]
    pub token: Option<String>,
}

/// Input for Execute — run a catalog agent operation.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "mut.agent.persona.execute.input@v1"))]
pub struct ExecuteInput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":210,"context":"workflow_operation","ip":[10,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"406e04a042dd755124f5a19c36fa5de08c8641b993798c0915e9fe66a611ddca","unstructured":"yes"} */ /// Agent type from the catalog (e.g. rust-pro, memory).
    pub agent_type: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"ai_agent","evidence":[{"chunk_id":"chk_ver_e8e7ad253323db5b3b6d5249_structured-v3_3","chunk_sha256":"943cc430c0bb0c6ac7d22f3f0e175946a4217f5b47680ee43362428dea8a6fee","source_sha256":"318d7494e4cf7ec81d0648f7d229174c0df6985866cfb2032abdf37adad7bc24","source_uri":"https://raw.githubusercontent.com/oscal-compass/agentic-agile-authoring/bc0883cafab6067c25e05b65570c367a464c0e08/docs/architecture.md","version_id":"ver_e8e7ad253323db5b3b6d5249"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"action","source_fingerprint":"4b570cf24095b9c39a50f2b38f79d1f2271cb2da64a040a171d09c0974e550fb","unstructured":"yes"} */ /// Operation name advertised by that agent.
    pub operation: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"workflow_operation","ip":[40,970],"pii":[420,590]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c79c008f44f5e71258dcaafffcff83714a0ab809b7e8af726763738c8dd6de91","unstructured":"yes"} */ /// Optional working path.
    #[serde(default)]
    pub path: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"arbitrary_content","ip":[50,950],"pii":[620,620]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"b2b8b5c0248918adaef91f3bb42b88bd3f04e183370261fde308538bd06a1c1c","unstructured":"yes"} */ /// Free-form query (persona agents).
    #[serde(default)]
    pub query: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"workflow_operation","ip":[80,930],"pii":[540,540]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3722e171ff67433b1b1d49fed42eec9401ac16e5d3ad35ac85d7dcb757cd7841","unstructured":"yes"} */ /// Operation arguments object.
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
"group#58250a871059da9ad11bb810f9ccff09f75a0aa4d3c1c732e0eea3b51d881507":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_99","chunk_sha256":"1bf06a12b03a1a583b15912e99a98fbd27df36babd7d381ab04ab6da13ae6be1","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":620,"context":"identity_access","pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"58250a871059da9ad11bb810f9ccff09f75a0aa4d3c1c732e0eea3b51d881507","unstructured":"yes","targets":["method_result:get_identity#/methods/get_identity/returns/$defs/Persona/properties/agent_type","state#/fields/personas/field_type/array/object/agent_type"]},
"group#b8a7a78c2fd06b4dc426cce482672072d9c085b6d50e1e6e39f8be300e908126":{"direct_pii":"yes","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_101","chunk_sha256":"d780d76404e8afc068bf26d6a7427d032af2a61e765d07acbb654d11f2e495e1","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":570,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"b8a7a78c2fd06b4dc426cce482672072d9c085b6d50e1e6e39f8be300e908126","unstructured":"yes","targets":["method_result:get_identity#/methods/get_identity/returns/$defs/Persona/properties/name","state#/fields/personas/field_type/array/object/name"]},
"group#1184a8b68b8fe303f2581b098d4527f2748f9a54b23c1cdff091b2825a4a833f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"identity_access","ip":[30,970],"pii":[210,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"1184a8b68b8fe303f2581b098d4527f2748f9a54b23c1cdff091b2825a4a833f","unstructured":"yes","targets":["method_result:get_identity#/methods/get_identity/returns/$defs/Persona/properties/description","state#/fields/personas/field_type/array/object/description"]},
"group#8c58109fcac1126c3f5d0e0d0109b45a769cfd92fd97b9ab291c8fc01ff1b462":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"code_schema","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8c58109fcac1126c3f5d0e0d0109b45a769cfd92fd97b9ab291c8fc01ff1b462","unstructured":"unresolved","targets":["method_result:get_identity#/methods/get_identity/returns/$defs/Persona/properties/category"]},
"group#454a46325e7f050d68b29c67ae18363f24ca4e752cee433934d6242dd61a1b73":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"code_schema","ip":[50,960],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"454a46325e7f050d68b29c67ae18363f24ca4e752cee433934d6242dd61a1b73","unstructured":"yes","targets":["method_result:get_identity#/methods/get_identity/returns/$defs/Persona/properties/operations","state#/fields/personas/field_type/array/object/operations"]},
"group#ad1672bde6ff27837ca2ca47736b36aa753837f5989fe37f1b9847f904ca56ca":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"code_schema","ip":[60,950],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ad1672bde6ff27837ca2ca47736b36aa753837f5989fe37f1b9847f904ca56ca","unstructured":"yes","targets":["method_result:get_identity#/methods/get_identity/returns/$defs/Persona/properties/operation_schemas"]},
"group#7077f5f5042bf555b547c028c0dfdd86e0cc3a1a4785a59357da89d5cde67133":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"code_schema","ip":[50,960],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7077f5f5042bf555b547c028c0dfdd86e0cc3a1a4785a59357da89d5cde67133","unstructured":"yes","targets":["method_result:get_identity#/methods/get_identity/returns/$defs/PersonaOperationSchema/properties/name"]},
"group#28a2e29a6125c9c226eb93cb0bd3a9325bfc12ccdb978a8e7586ddf7783047d4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"code_schema","ip":[50,960],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"28a2e29a6125c9c226eb93cb0bd3a9325bfc12ccdb978a8e7586ddf7783047d4","unstructured":"yes","targets":["method_result:get_identity#/methods/get_identity/returns/$defs/PersonaOperationSchema/properties/description"]},
"group#a2fd14bd1f78a105dc966174dedd57481ff90246f8e065832cb9604e5cad160c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"code_schema","ip":[90,910],"pii":[220,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a2fd14bd1f78a105dc966174dedd57481ff90246f8e065832cb9604e5cad160c","unstructured":"yes","targets":["method_result:get_identity#/methods/get_identity/returns/$defs/PersonaOperationSchema/properties/input_schema","state#/fields/personas/field_type/array/object/operation_schemas/field_type/array/object/input_schema"]},
"group#9924d1d7f4890692d6e1cf7f39456f928e66872de1baf5ff9b34a11cd90eaa90":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"code_schema","ip":[110,900],"pii":[180,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9924d1d7f4890692d6e1cf7f39456f928e66872de1baf5ff9b34a11cd90eaa90","unstructured":"yes","targets":["method_result:get_identity#/methods/get_identity/returns/$defs/PersonaOperationSchema/properties/output_schema","state#/fields/personas/field_type/array/object/operation_schemas/field_type/array/object/output_schema"]},
"group#2a72854fa41448ce5e9b9b98552ef117cac649c71c12805b589321b3d564acc2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"application_component","ip":[20,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"2a72854fa41448ce5e9b9b98552ef117cac649c71c12805b589321b3d564acc2","unstructured":"yes","targets":["state#/fields/status"]},
"group#7a7408d07b324d92bc1ecab54b7533bb864a8f775b5339a28b303dfa0127c550":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"structural_metadata","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"7a7408d07b324d92bc1ecab54b7533bb864a8f775b5339a28b303dfa0127c550","unstructured":"no","targets":["state#/fields/persona_count"]},
"group#d7b9e404b38904a6862811bf330dd84efeb7d8fbe2e697c64227488c57e73a02":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"application_component","ip":[80,930],"pii":[260,740]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d7b9e404b38904a6862811bf330dd84efeb7d8fbe2e697c64227488c57e73a02","unstructured":"yes","targets":["state#/fields/personas"]},
"group#ea197be0ac05fa937ef3e2e16260e56fa82c334c1075f6a8cb92508057a4032d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"identity_access","ip":[20,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ea197be0ac05fa937ef3e2e16260e56fa82c334c1075f6a8cb92508057a4032d","unstructured":"yes","targets":["method_input:get_identity#/methods/get_identity/args/properties/agent_type"]},
"group#b1187b26ed2573099eba4e4383614c87352f3e1e2cfb348fdfd447cb8f71e873":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"identity_access","ip":[40,960],"pii":[450,570]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"b1187b26ed2573099eba4e4383614c87352f3e1e2cfb348fdfd447cb8f71e873","unstructured":"yes","targets":["method_result:get_identity#/methods/get_identity/returns/properties/persona"]},
"group#834eabf2152744ba9a2066ad1f641557efb83287a53441b450acd4568a3f5c97":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_977a3746f2ab4b789b86d8eb_structured-v3_2","chunk_sha256":"4f3913cbcc77723a7c2393f8d129d45870e230a1f667cfa1b56750fabeef104f","source_sha256":"03b5f397d4b970a7ee33c7c1181f0d9384d24de9ee3cff091ce3aae7215f4364","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/ia/ia-4.md","version_id":"ver_977a3746f2ab4b789b86d8eb"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":780,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"834eabf2152744ba9a2066ad1f641557efb83287a53441b450acd4568a3f5c97","unstructured":"yes","targets":["method_input:set_identity#/methods/set_identity/args/properties/agent_type"]},
"group#8a731992919d6a2c825bb0a5235df7867718fdb0e32bb6830ed1800e550d7461":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"identity_access","ip":[40,960],"pii":[630,540]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8a731992919d6a2c825bb0a5235df7867718fdb0e32bb6830ed1800e550d7461","unstructured":"yes","targets":["method_input:set_identity#/methods/set_identity/args/properties/name"]},
"group#02056105273eac88c554b977425e8ce0136712945481dc25be90e8a4796fed06":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"identity_access","ip":[40,960],"pii":[420,580]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"02056105273eac88c554b977425e8ce0136712945481dc25be90e8a4796fed06","unstructured":"yes","targets":["method_input:set_identity#/methods/set_identity/args/properties/description"]},
"group#af108ed3d2be60ed27dc9d82fbdf3b6fc71ba431bc99200f6c06d5c3cafd4471":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_35f5eb891275eba8d69849ee_structured-v2_2393","chunk_sha256":"580acf708bb076dfba8836232f4d6d7c1f4cf3be481fc699fccbad334c8e2f8e","source_sha256":"9ada1f640b91072b96ffed1fd469cbef62fab4a4b53817088c603c2a7111f6ff","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_35f5eb891275eba8d69849ee"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":960,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"af108ed3d2be60ed27dc9d82fbdf3b6fc71ba431bc99200f6c06d5c3cafd4471","unstructured":"yes","targets":["method_input:authenticate#/methods/authenticate/args/properties/agent_type"]},
"group#bd88918fb07d8f5611ffd0722384058053a5f9d9666226e89bab583fe014b395":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_5168","chunk_sha256":"48b8bc6b4fc316a132f1e8b4598c56f72fe36b3b29e5716bdd86a7c2a679be63","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"identity_access","pii":[640,590]},"rubric":"field-context-grounded-v3-shared","secret":"yes","semantic_role":"credential","source_fingerprint":"bd88918fb07d8f5611ffd0722384058053a5f9d9666226e89bab583fe014b395","unstructured":"yes","targets":["method_input:authenticate#/methods/authenticate/args/properties/credentials"]},
"group#056d352cb25ff472e66b9e58d90b5bd2d555a403b91927724371c1bb88de1fac":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_5198","chunk_sha256":"6a023629a57e31b3a1c1f75cb583d5f993b0d3d0417dab1ca60c3f4cdc11b4a0","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"outcome","source_fingerprint":"056d352cb25ff472e66b9e58d90b5bd2d555a403b91927724371c1bb88de1fac","unstructured":"no","targets":["method_result:authenticate#/methods/authenticate/returns/properties/authenticated"]},
"group#4cbb5e146ea9f2a91355dcd4a71f6cf4f060c6b66b7c8bed9cc5de36b12a0fbe":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_5198","chunk_sha256":"6a023629a57e31b3a1c1f75cb583d5f993b0d3d0417dab1ca60c3f4cdc11b4a0","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"yes","semantic_role":"credential","source_fingerprint":"4cbb5e146ea9f2a91355dcd4a71f6cf4f060c6b66b7c8bed9cc5de36b12a0fbe","unstructured":"yes","targets":["method_result:authenticate#/methods/authenticate/returns/properties/token"]},
"group#406e04a042dd755124f5a19c36fa5de08c8641b993798c0915e9fe66a611ddca":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":210,"context":"workflow_operation","ip":[10,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"406e04a042dd755124f5a19c36fa5de08c8641b993798c0915e9fe66a611ddca","unstructured":"yes","targets":["method_input:execute#/methods/execute/args/properties/agent_type"]},
"group#4b570cf24095b9c39a50f2b38f79d1f2271cb2da64a040a171d09c0974e550fb":{"direct_pii":"no","domain":"ai_agent","evidence":[{"chunk_id":"chk_ver_e8e7ad253323db5b3b6d5249_structured-v3_3","chunk_sha256":"943cc430c0bb0c6ac7d22f3f0e175946a4217f5b47680ee43362428dea8a6fee","source_sha256":"318d7494e4cf7ec81d0648f7d229174c0df6985866cfb2032abdf37adad7bc24","source_uri":"https://raw.githubusercontent.com/oscal-compass/agentic-agile-authoring/bc0883cafab6067c25e05b65570c367a464c0e08/docs/architecture.md","version_id":"ver_e8e7ad253323db5b3b6d5249"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"action","source_fingerprint":"4b570cf24095b9c39a50f2b38f79d1f2271cb2da64a040a171d09c0974e550fb","unstructured":"yes","targets":["method_input:execute#/methods/execute/args/properties/operation"]},
"group#c79c008f44f5e71258dcaafffcff83714a0ab809b7e8af726763738c8dd6de91":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"workflow_operation","ip":[40,970],"pii":[420,590]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c79c008f44f5e71258dcaafffcff83714a0ab809b7e8af726763738c8dd6de91","unstructured":"yes","targets":["method_input:execute#/methods/execute/args/properties/path"]},
"group#b2b8b5c0248918adaef91f3bb42b88bd3f04e183370261fde308538bd06a1c1c":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"arbitrary_content","ip":[50,950],"pii":[620,620]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"b2b8b5c0248918adaef91f3bb42b88bd3f04e183370261fde308538bd06a1c1c","unstructured":"yes","targets":["method_input:execute#/methods/execute/args/properties/query"]},
"group#3722e171ff67433b1b1d49fed42eec9401ac16e5d3ad35ac85d7dcb757cd7841":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"workflow_operation","ip":[80,930],"pii":[540,540]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3722e171ff67433b1b1d49fed42eec9401ac16e5d3ad35ac85d7dcb757cd7841","unstructured":"yes","targets":["method_input:execute#/methods/execute/args/properties/args"]},
"group#c1d4d8526544db49a1f4cff159d452bd5e21044d0aa26e403985e664029a7b1b":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"application_component","ip":[50,960],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c1d4d8526544db49a1f4cff159d452bd5e21044d0aa26e403985e664029a7b1b","unstructured":"yes","targets":["state#/fields/personas/field_type/array"]},
"group#357c8cb2f65d0f7f5d30a50311d99a72d65f823d8735833f5c78b3c636a18135":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":270,"context":"application_component","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"357c8cb2f65d0f7f5d30a50311d99a72d65f823d8735833f5c78b3c636a18135","unstructured":"yes","targets":["state#/fields/personas/field_type/array/object/category"]},
"group#55b7959dd7b755cc411f0c54ed92131ba617fe532555df43f5f05a0c1a20cbbc":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"code_schema","ip":[90,930],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"55b7959dd7b755cc411f0c54ed92131ba617fe532555df43f5f05a0c1a20cbbc","unstructured":"yes","targets":["state#/fields/personas/field_type/array/object/operation_schemas"]},
"group#d4ba938fe8ea4ddd1dbb3143926c7d6b9b516d8340836c04716198c9afe4d6de":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"code_schema","ip":[60,950],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d4ba938fe8ea4ddd1dbb3143926c7d6b9b516d8340836c04716198c9afe4d6de","unstructured":"yes","targets":["state#/fields/personas/field_type/array/object/operation_schemas/field_type/array"]},
"group#0c5b940eaa7930bd8f49ace4a1ba52e29d6231f31f8f67beecdde8a6b78357c8":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"code_schema","ip":[40,970],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"0c5b940eaa7930bd8f49ace4a1ba52e29d6231f31f8f67beecdde8a6b78357c8","unstructured":"yes","targets":["state#/fields/personas/field_type/array/object/operation_schemas/field_type/array/object/description"]},
"group#5e7a8f585dbedcad457f8b24b0534e73ef3025f40e3e706f9d44629685f8286c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"code_schema","ip":[40,970],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5e7a8f585dbedcad457f8b24b0534e73ef3025f40e3e706f9d44629685f8286c","unstructured":"yes","targets":["state#/fields/personas/field_type/array/object/operation_schemas/field_type/array/object/name"]},
"group#107fdb4cf37488f4daa6b4330d37314d4d0fd5187b24aa98f8af5f1693f2d862":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"workflow_operation","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"107fdb4cf37488f4daa6b4330d37314d4d0fd5187b24aa98f8af5f1693f2d862","unstructured":"yes","targets":["state#/fields/personas/field_type/array/object/operations/field_type/array"]},
"group#5c44057de210e6940e0105f29033c228389cfbe68fc85dedf935cc30cf469775":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_5119","chunk_sha256":"65ecae594460921453e2ea33be2a97a5bdbdf9267eeaa6fd6351b4091ff574ae","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"identity_access","pii":[940,690]},"rubric":"field-context-grounded-v3-shared","secret":"yes","semantic_role":"unresolved","source_fingerprint":"5c44057de210e6940e0105f29033c228389cfbe68fc85dedf935cc30cf469775","unstructured":"yes","targets":["method_input:authenticate#/methods/authenticate/args"]},
"group#1ce2a8706a3424a9a96761d853374e4df1433e50d7269cb02fba358f41446708":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_bf9e4a606076a9a6ab379d78_structured-v2_2795","chunk_sha256":"f37af1a0937fc3b591bdaa6a0227c0ec4b5a0350cc921cb5ec08cfb9dd748472","source_sha256":"a408708dcc11c864ebf98e8df9f64c07e0daf778e33f8bd71b40120da3db6a96","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_bf9e4a606076a9a6ab379d78"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"identity_access","pii":[750,580]},"rubric":"field-context-grounded-v3-shared","secret":"yes","semantic_role":"credential","source_fingerprint":"1ce2a8706a3424a9a96761d853374e4df1433e50d7269cb02fba358f41446708","unstructured":"yes","targets":["method_input:authenticate#/methods/authenticate/args/properties/credentials/additionalProperties"]},
"group#f91c9200e9782400fff51a733186976dd0cf5a13372adcbc457c7cfe92de96d6":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"identity_access","ip":[10,990],"pii":[670,600]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f91c9200e9782400fff51a733186976dd0cf5a13372adcbc457c7cfe92de96d6","unstructured":"yes","targets":["method_result:authenticate#/methods/authenticate/returns"]},
"group#fa7a491504e134ebadc34679a76c57121ef1cd282a425e092d344ac171ca9aef":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"workflow_operation","ip":[30,970],"pii":[120,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"fa7a491504e134ebadc34679a76c57121ef1cd282a425e092d344ac171ca9aef","unstructured":"unresolved","targets":["method_input:delete_trigger#/methods/delete_trigger/args"]},
"group#9cb318b84bc0a8ea2763c9a5a31f1edb69d1caf8eb292159b445f7b9f75a6493":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"code_schema","ip":[20,980],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9cb318b84bc0a8ea2763c9a5a31f1edb69d1caf8eb292159b445f7b9f75a6493","unstructured":"no","targets":["method_input:delete_trigger#/methods/delete_trigger/args/additionalProperties"]},
"group#483e6d4f4f1e728a5ecaa9fb1e57185f7256b06909cbef28c7eeff17be7f9c3d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"workflow_operation","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"483e6d4f4f1e728a5ecaa9fb1e57185f7256b06909cbef28c7eeff17be7f9c3d","unstructured":"no","targets":["method_input:delete_trigger#/methods/delete_trigger/args/properties/expected_revision"]},
"group#055c4cd34dd94929c11ec96294787218f868266859db8cdddc5acf376769dbca":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"workflow_operation","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"055c4cd34dd94929c11ec96294787218f868266859db8cdddc5acf376769dbca","unstructured":"yes","targets":["method_input:delete_trigger#/methods/delete_trigger/args/properties/trigger_id"]},
"group#f80392e22670351b6bbbcdf5da1ba7cbc71059890a7a0e011467fece6d843b4f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"code_schema","ip":[30,970],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f80392e22670351b6bbbcdf5da1ba7cbc71059890a7a0e011467fece6d843b4f","unstructured":"unresolved","targets":["method_result:delete_trigger#/methods/delete_trigger/returns"]},
"group#87531b88bdc4c859f56a08721d99a548b005ed9758ae9179c1d3934a54b383b7":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"code_schema","ip":[30,970],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"87531b88bdc4c859f56a08721d99a548b005ed9758ae9179c1d3934a54b383b7","unstructured":"no","targets":["method_result:delete_trigger#/methods/delete_trigger/returns/additionalProperties"]},
"group#4d8d362add1fecba5575d32ece539ba7048bc5901ddd9c8bf6be9cf9091861b1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"workflow_operation","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"4d8d362add1fecba5575d32ece539ba7048bc5901ddd9c8bf6be9cf9091861b1","unstructured":"no","targets":["method_result:delete_trigger#/methods/delete_trigger/returns/properties/deleted"]},
"group#6cab372ae44b2dc2e3f5827b8c81f84c1feb71365d00b0bf9f084460cdb376ae":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"workflow_operation","ip":[10,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6cab372ae44b2dc2e3f5827b8c81f84c1feb71365d00b0bf9f084460cdb376ae","unstructured":"no","targets":["method_result:delete_trigger#/methods/delete_trigger/returns/properties/revision"]},
"group#3b5fd137e3c5d2ca94735e65a71d0e9aacacdf4d25ddffbdede5825f99b10ca7":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"workflow_operation","ip":[40,960],"pii":[350,660]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3b5fd137e3c5d2ca94735e65a71d0e9aacacdf4d25ddffbdede5825f99b10ca7","unstructured":"yes","targets":["method_input:execute#/methods/execute/args"]},
"group#d4590f4cbcb83d2fb1809092a06448baec1755f3023b45da1632e3a15c8730a6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"workflow_operation","ip":[80,920],"pii":[380,620]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d4590f4cbcb83d2fb1809092a06448baec1755f3023b45da1632e3a15c8730a6","unstructured":"yes","targets":["method_result:execute#/methods/execute/returns"]},
"group#626aa9a0351a38232b559b6414ee63a7565cd7feaed2bd177c3209409c60cb70":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"workflow_operation","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"626aa9a0351a38232b559b6414ee63a7565cd7feaed2bd177c3209409c60cb70","unstructured":"yes","targets":["method_result:execute#/methods/execute/returns/properties/agent_type"]},
"group#7a5f9f67e87069dc5cac683eb3f941581c5c75f2cf48605541098956134b01d5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"arbitrary_content","ip":[100,900],"pii":[400,610]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"7a5f9f67e87069dc5cac683eb3f941581c5c75f2cf48605541098956134b01d5","unstructured":"yes","targets":["method_result:execute#/methods/execute/returns/properties/data"]},
"group#368d2f170ab578eb68a6c7b3a39b7562ab59025ea096e9cefa1aaa04bd976b27":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"workflow_operation","ip":[30,970],"pii":[320,680]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"368d2f170ab578eb68a6c7b3a39b7562ab59025ea096e9cefa1aaa04bd976b27","unstructured":"yes","targets":["method_result:execute#/methods/execute/returns/properties/message"]},
"group#f0d3883833bc38cfed464e9c7fb9524cba08b0b3151cb30570745896ee393109":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"structural_metadata","ip":[20,980],"pii":[310,700]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f0d3883833bc38cfed464e9c7fb9524cba08b0b3151cb30570745896ee393109","unstructured":"yes","targets":["method_result:execute#/methods/execute/returns/properties/metadata"]},
"group#cef90fa60b1e98732235a1d8e38fa95ba3bf5123171515d49d4b11761d9be1f4":{"direct_pii":"no","domain":"audit","evidence":[{"chunk_id":"chk_ver_e823fd303d024a79cf4c1bfb_structured-v3_350","chunk_sha256":"ccc411ab7f3ec54d5f14f51f3ef9f788a41a8681e93c7c27bd2c414b5ad3fe83","source_sha256":"fd68bad4c1fee98dd1b2511884b585fb1f14265d4c5693d0492a25dd66e73dde","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-171/rev3/json/NIST_SP800-171_rev3_catalog.json","version_id":"ver_e823fd303d024a79cf4c1bfb"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"action","source_fingerprint":"cef90fa60b1e98732235a1d8e38fa95ba3bf5123171515d49d4b11761d9be1f4","unstructured":"yes","targets":["method_result:execute#/methods/execute/returns/properties/operation"]},
"group#ec81f4961c835d671ce94e4ee7e1dbaf08b97bf4134f91a0f743fbb1991e8117":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"workflow_operation","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"ec81f4961c835d671ce94e4ee7e1dbaf08b97bf4134f91a0f743fbb1991e8117","unstructured":"no","targets":["method_result:execute#/methods/execute/returns/properties/success"]},
"group#069916e7dd8997c4c54330d9aa0eee34865f5ce58a12a6f79700e7603e9dd0e5":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"identity_access","ip":[20,980],"pii":[500,490]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"069916e7dd8997c4c54330d9aa0eee34865f5ce58a12a6f79700e7603e9dd0e5","unstructured":"yes","targets":["method_input:get_identity#/methods/get_identity/args"]},
"group#14ba2af368eacc36055e5e3de2d70d8aafe3e6d8cfc908f59c3515fe99fbaa5e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"identity_access","ip":[40,970],"pii":[250,750]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"14ba2af368eacc36055e5e3de2d70d8aafe3e6d8cfc908f59c3515fe99fbaa5e","unstructured":"yes","targets":["method_result:get_identity#/methods/get_identity/returns"]},
"group#90ac277fe801769e87a3b34a133d1a71ab66bf92bef8b350cc6559954350edc4":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"code_schema","ip":[40,970],"pii":[170,810]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"90ac277fe801769e87a3b34a133d1a71ab66bf92bef8b350cc6559954350edc4","unstructured":"yes","targets":["method_result:get_identity#/methods/get_identity/returns/$defs/Persona"]},
"group#99b80fe45009b433c722cd4aca31b40361dbf804686178f510b4517b81f934ac":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"code_schema","ip":[50,960],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"99b80fe45009b433c722cd4aca31b40361dbf804686178f510b4517b81f934ac","unstructured":"yes","targets":["method_result:get_identity#/methods/get_identity/returns/$defs/Persona/properties/operation_schemas/items"]},
"group#759bda34b2b5fd16687310e3cc02a8eff1a966f5ff9c3d428d8a8d9557ab0fa9":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"workflow_operation","ip":[20,980],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"759bda34b2b5fd16687310e3cc02a8eff1a966f5ff9c3d428d8a8d9557ab0fa9","unstructured":"yes","targets":["method_result:get_identity#/methods/get_identity/returns/$defs/Persona/properties/operations/items"]},
"group#96751ed8b005f80dcbca8792bad4f99e8e85b6e1670cf3e1520ed60aec344924":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"code_schema","ip":[30,970],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"96751ed8b005f80dcbca8792bad4f99e8e85b6e1670cf3e1520ed60aec344924","unstructured":"yes","targets":["method_result:get_identity#/methods/get_identity/returns/$defs/PersonaOperationSchema"]},
"group#ac8d88871d6d031c1fd6b91003c50b9b15f8e96fd501bf3e9a8bfc7462fa30b6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"identity_access","ip":[30,970],"pii":[180,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ac8d88871d6d031c1fd6b91003c50b9b15f8e96fd501bf3e9a8bfc7462fa30b6","unstructured":"unresolved","targets":["method_result:get_identity#/methods/get_identity/returns/properties/persona/anyOf/0"]},
"group#e03fb108f4436eb5a2c3696df531987ce3b434183939a0172c2b9774c61f145e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"identity_access","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e03fb108f4436eb5a2c3696df531987ce3b434183939a0172c2b9774c61f145e","unstructured":"no","targets":["method_result:get_identity#/methods/get_identity/returns/properties/persona/anyOf/1"]},
"group#87579e693f6134cc12573998251148754e01ad66e3852601f5a61883518ad7bc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"code_schema","ip":[40,970],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"87579e693f6134cc12573998251148754e01ad66e3852601f5a61883518ad7bc","unstructured":"unresolved","targets":["method_input:list_triggers#/methods/list_triggers/args"]},
"group#76c4d68d623bf3e89ac2f1bdb83cdf76b460e7e23950b80f3f6a67511bf3253e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"code_schema","ip":[20,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"76c4d68d623bf3e89ac2f1bdb83cdf76b460e7e23950b80f3f6a67511bf3253e","unstructured":"no","targets":["method_input:list_triggers#/methods/list_triggers/args/additionalProperties"]},
"group#7cccb876de14db64aba5079687d8aec40ab04eab41c5efc3acac3db006ad0e63":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"code_schema","ip":[30,970],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7cccb876de14db64aba5079687d8aec40ab04eab41c5efc3acac3db006ad0e63","unstructured":"yes","targets":["method_result:list_triggers#/methods/list_triggers/returns"]},
"group#3003eb333b5069dff3264e93db1aca3939296068298ab4a3667dab04da127bac":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"code_schema","ip":[40,960],"pii":[150,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3003eb333b5069dff3264e93db1aca3939296068298ab4a3667dab04da127bac","unstructured":"yes","targets":["method_input:set_trigger#/methods/set_trigger/args/$defs/AgentTrigger","method_result:list_triggers#/methods/list_triggers/returns/$defs/AgentTrigger","method_result:set_trigger#/methods/set_trigger/returns/$defs/AgentTrigger"]},
"group#793afcb90351a32e103799d23fa8004884e996d594eaf39de184da16b82652d2":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"code_schema","ip":[40,970],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"793afcb90351a32e103799d23fa8004884e996d594eaf39de184da16b82652d2","unstructured":"no","targets":["method_input:set_trigger#/methods/set_trigger/args/$defs/AgentTrigger/additionalProperties","method_result:list_triggers#/methods/list_triggers/returns/$defs/AgentTrigger/additionalProperties","method_result:set_trigger#/methods/set_trigger/returns/$defs/AgentTrigger/additionalProperties"]},
"group#411e833672657dc7de0adc2c8ad221daee97528e0b91e13a8de739fe6e2f0b92":{"direct_pii":"unresolved","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_b31837cfa6a88670867edd5f_structured-v2_2634","chunk_sha256":"18ab5747cd102821ff2504946af6ac2e7c127b66df382eeb838782f22f600ec8","source_sha256":"2669049c8022811243fab135cc9e807212655386d040219b6d24c501d1573da9","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_b31837cfa6a88670867edd5f"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"identity_access","pii":[2380,400]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"411e833672657dc7de0adc2c8ad221daee97528e0b91e13a8de739fe6e2f0b92","unstructured":"yes","targets":["method_input:set_trigger#/methods/set_trigger/args/$defs/AgentTrigger/properties/agent_session_id","method_result:list_triggers#/methods/list_triggers/returns/$defs/AgentTrigger/properties/agent_session_id","method_result:set_trigger#/methods/set_trigger/returns/$defs/AgentTrigger/properties/agent_session_id"]},
"group#3c837ffcde7dcadd7bdab8362410290c912f00ce157286e429df40383e192c5f":{"direct_pii":"no","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"identity_access","decisions":{"direct_pii":[910,2060],"linkable_pii":[910,2060]},"ip":[20,990],"pii":[60,950]},"rubric":"field-context-v5-semantic-choice","secret":"unresolved","semantic_role":"policy","source_fingerprint":"3c837ffcde7dcadd7bdab8362410290c912f00ce157286e429df40383e192c5f","unstructured":"yes","targets":["method_input:set_trigger#/methods/set_trigger/args/$defs/AgentTrigger/properties/allowed_methods","method_result:list_triggers#/methods/list_triggers/returns/$defs/AgentTrigger/properties/allowed_methods","method_result:set_trigger#/methods/set_trigger/returns/$defs/AgentTrigger/properties/allowed_methods"]},
"group#ed31f7b9f607b77510f2385747a6ecee5516989f39338165cf7083b8e4068068":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"identity_access","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ed31f7b9f607b77510f2385747a6ecee5516989f39338165cf7083b8e4068068","unstructured":"yes","targets":["method_input:set_trigger#/methods/set_trigger/args/$defs/AgentTrigger/properties/allowed_methods/items","method_result:list_triggers#/methods/list_triggers/returns/$defs/AgentTrigger/properties/allowed_methods/items","method_result:set_trigger#/methods/set_trigger/returns/$defs/AgentTrigger/properties/allowed_methods/items"]},
"group#f53e8547e053895f00782e53e3e4fe0d52fe154ed6fc20d515ac3f7621cedafd":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"workflow_operation","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"f53e8547e053895f00782e53e3e4fe0d52fe154ed6fc20d515ac3f7621cedafd","unstructured":"no","targets":["method_input:set_trigger#/methods/set_trigger/args/$defs/AgentTrigger/properties/enabled","method_result:list_triggers#/methods/list_triggers/returns/$defs/AgentTrigger/properties/enabled","method_result:set_trigger#/methods/set_trigger/returns/$defs/AgentTrigger/properties/enabled"]},
"group#5f9f0f83b1774bb46726b1417c1d1b15486b6efea571f255a045c8684ceecc72":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"application_component","ip":[180,830],"pii":[170,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5f9f0f83b1774bb46726b1417c1d1b15486b6efea571f255a045c8684ceecc72","unstructured":"yes","targets":["method_input:set_trigger#/methods/set_trigger/args/$defs/AgentTrigger/properties/instructions","method_result:list_triggers#/methods/list_triggers/returns/$defs/AgentTrigger/properties/instructions","method_result:set_trigger#/methods/set_trigger/returns/$defs/AgentTrigger/properties/instructions"]},
"group#255f60f52fd9507900cf390368f7b577a9bcf3d5d9183d71a3926216cf371dd5":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"workflow_operation","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"255f60f52fd9507900cf390368f7b577a9bcf3d5d9183d71a3926216cf371dd5","unstructured":"no","targets":["method_input:set_trigger#/methods/set_trigger/args/$defs/AgentTrigger/properties/max_actions","method_result:list_triggers#/methods/list_triggers/returns/$defs/AgentTrigger/properties/max_actions","method_result:set_trigger#/methods/set_trigger/returns/$defs/AgentTrigger/properties/max_actions"]},
"group#5ca1d55158e4d258e900a38bdd7778741b772be4d117263554121cf053611ada":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"workflow_operation","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5ca1d55158e4d258e900a38bdd7778741b772be4d117263554121cf053611ada","unstructured":"no","targets":["method_input:set_trigger#/methods/set_trigger/args/$defs/AgentTrigger/properties/max_payload_bytes","method_result:list_triggers#/methods/list_triggers/returns/$defs/AgentTrigger/properties/max_payload_bytes","method_result:set_trigger#/methods/set_trigger/returns/$defs/AgentTrigger/properties/max_payload_bytes"]},
"group#6ced699d757c9c040bf57d434afbe953d302c8e306b07b006d988ef86632d301":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_1134","chunk_sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":510,"context":"workflow_operation"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"6ced699d757c9c040bf57d434afbe953d302c8e306b07b006d988ef86632d301","unstructured":"no","targets":["method_input:set_trigger#/methods/set_trigger/args/$defs/AgentTrigger/properties/timeout_ms","method_result:list_triggers#/methods/list_triggers/returns/$defs/AgentTrigger/properties/timeout_ms","method_result:set_trigger#/methods/set_trigger/returns/$defs/AgentTrigger/properties/timeout_ms"]},
"group#0d7ee481d5b532cbdd8dcbdd2d92c2aebc61e2e701a7e3f6c8b0275028091d17":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"workflow_operation","ip":[20,980],"pii":[140,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0d7ee481d5b532cbdd8dcbdd2d92c2aebc61e2e701a7e3f6c8b0275028091d17","unstructured":"yes","targets":["method_input:set_trigger#/methods/set_trigger/args/$defs/AgentTrigger/properties/topic_filter","method_result:list_triggers#/methods/list_triggers/returns/$defs/AgentTrigger/properties/topic_filter","method_result:set_trigger#/methods/set_trigger/returns/$defs/AgentTrigger/properties/topic_filter"]},
"group#fa361f66cbf794e2d75585adfd416c8ff3de0d1b83220e141bfe6106e200e031":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"structural_metadata","ip":[10,990],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"fa361f66cbf794e2d75585adfd416c8ff3de0d1b83220e141bfe6106e200e031","unstructured":"unresolved","targets":["method_input:set_trigger#/methods/set_trigger/args/$defs/AgentTrigger/properties/trigger_id","method_result:list_triggers#/methods/list_triggers/returns/$defs/AgentTrigger/properties/trigger_id","method_result:set_trigger#/methods/set_trigger/returns/$defs/AgentTrigger/properties/trigger_id"]},
"group#5f227bfac2a7734c5566aecae9f230a90a86dd0d36a2218beb7d5cebe1fb78be":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"code_schema","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5f227bfac2a7734c5566aecae9f230a90a86dd0d36a2218beb7d5cebe1fb78be","unstructured":"no","targets":["method_result:list_triggers#/methods/list_triggers/returns/additionalProperties"]},
"group#ad78ce171cb8442fd8f2e32c6978d06a1b4dde85766aa0b6d2b478fbe59eec85":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"structural_metadata","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ad78ce171cb8442fd8f2e32c6978d06a1b4dde85766aa0b6d2b478fbe59eec85","unstructured":"no","targets":["method_result:list_triggers#/methods/list_triggers/returns/properties/revision"]},
"group#c04e074d7861043d255eb647d6e69330bfc56b97a1bd87831415b9b2d48c312b":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":270,"context":"workflow_operation","ip":[30,970],"pii":[440,570]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c04e074d7861043d255eb647d6e69330bfc56b97a1bd87831415b9b2d48c312b","unstructured":"yes","targets":["method_result:list_triggers#/methods/list_triggers/returns/properties/triggers"]},
"group#a121d3edaddce72edb996606251a2c44da34ae0a963fa72f666c1d29bd0564ec":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":280,"context":"structural_metadata","ip":[20,980],"pii":[200,810]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a121d3edaddce72edb996606251a2c44da34ae0a963fa72f666c1d29bd0564ec","unstructured":"unresolved","targets":["method_result:list_triggers#/methods/list_triggers/returns/properties/triggers/items"]},
"group#cf4d1986d8a3c726a9431d1268884e078ae556dd0e85b37ae4b6b7036758c208":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"identity_access","ip":[20,980],"pii":[930,620]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cf4d1986d8a3c726a9431d1268884e078ae556dd0e85b37ae4b6b7036758c208","unstructured":"yes","targets":["method_input:set_identity#/methods/set_identity/args"]},
"group#ec0f432f8bb479384c057ae56651d83c81df71c84ec5613480804d73fbe24611":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"code_schema","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ec0f432f8bb479384c057ae56651d83c81df71c84ec5613480804d73fbe24611","unstructured":"no","targets":["method_result:set_identity#/methods/set_identity/returns"]},
"group#327b5edef05bd520049bfb21a7acefadc12b383338ee8afb9f5b338e44b82d72":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":280,"context":"code_schema","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"327b5edef05bd520049bfb21a7acefadc12b383338ee8afb9f5b338e44b82d72","unstructured":"no","targets":["method_result:set_identity#/methods/set_identity/returns/properties/success"]},
"group#833d20f8c8fdf80468455651093e1aec1868c9ff22ca1a096876e2e351426021":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"code_schema","ip":[30,970],"pii":[290,720]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"833d20f8c8fdf80468455651093e1aec1868c9ff22ca1a096876e2e351426021","unstructured":"unresolved","targets":["method_input:set_trigger#/methods/set_trigger/args"]},
"group#2b91bfc91a8316c147cac4be3485bebbe092d3a598f629bb1d36a9bd93165055":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"code_schema","ip":[30,970],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2b91bfc91a8316c147cac4be3485bebbe092d3a598f629bb1d36a9bd93165055","unstructured":"no","targets":["method_input:set_trigger#/methods/set_trigger/args/additionalProperties"]},
"group#09ce2c4172ff0fe4c6e3c75252fe6ce08117d3495da6b67f6dde83b5b1ff567f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"structural_metadata","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"09ce2c4172ff0fe4c6e3c75252fe6ce08117d3495da6b67f6dde83b5b1ff567f","unstructured":"no","targets":["method_input:set_trigger#/methods/set_trigger/args/properties/expected_revision"]},
"group#81a33b9bd0cc6d92b705be1fff94735311673e19d994db13487c994e6e79d466":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"workflow_operation","ip":[40,960],"pii":[220,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"81a33b9bd0cc6d92b705be1fff94735311673e19d994db13487c994e6e79d466","unstructured":"unresolved","targets":["method_input:set_trigger#/methods/set_trigger/args/properties/trigger"]},
"group#8f824c435e1207dbcb65ae34733f1d3223dc46d584c393d359e2dfc617eb4f4d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"code_schema","ip":[20,980],"pii":[230,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8f824c435e1207dbcb65ae34733f1d3223dc46d584c393d359e2dfc617eb4f4d","unstructured":"unresolved","targets":["method_result:set_trigger#/methods/set_trigger/returns"]},
"group#4534f5212b69a31dfd0f02911422248d6da66963c47576b66c22b22357b22622":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"code_schema","ip":[20,980],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4534f5212b69a31dfd0f02911422248d6da66963c47576b66c22b22357b22622","unstructured":"no","targets":["method_result:set_trigger#/methods/set_trigger/returns/additionalProperties"]},
"group#603fff9bba08d124363032eed14418643ce8d620ce2d3059b078a2a844a78eb9":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"structural_metadata","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"603fff9bba08d124363032eed14418643ce8d620ce2d3059b078a2a844a78eb9","unstructured":"no","targets":["method_result:set_trigger#/methods/set_trigger/returns/properties/created"]},
"group#2f320b10fad4eed8210d10a90f59edcb2a3bcad1fdd6bc1d234a5189103d53f6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"structural_metadata","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2f320b10fad4eed8210d10a90f59edcb2a3bcad1fdd6bc1d234a5189103d53f6","unstructured":"no","targets":["method_result:set_trigger#/methods/set_trigger/returns/properties/revision"]},
"group#999df6f4da937ada4464d986b69d808e8e4b69157469915f492cc6c958948925":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"application_component","ip":[40,970],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"999df6f4da937ada4464d986b69d808e8e4b69157469915f492cc6c958948925","unstructured":"unresolved","targets":["method_result:set_trigger#/methods/set_trigger/returns/properties/trigger"]}
}"####,
    }
}
// End source-owned Jev field context.
