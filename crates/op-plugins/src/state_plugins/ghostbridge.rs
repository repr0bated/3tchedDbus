//! Ghostbridge plugin — bridge identity, TLS management, and Ghostrunner surface.
//!
//! Ghostbridge is the inward-facing bridge that extends threetched's routing with
//! TLS-backed gRPC-Web connectivity, wireguard-pubkey identity, and the
//! Ghostrunner browser UI surface. It follows the same
//! `PluginSchema`/`StatePlugin` pattern as every other state plugin — no
//! centralized registry, no JSON-RPC, no SQL — just a 1:1 schema declaration.

use super::plugin_scaffold_helpers::method_decl_from_schemars_with_output;
use anyhow::Result;
use async_trait::async_trait;
use op_state::{ApplyResult, Checkpoint, DiffMetadata, PluginCapabilities, StateDiff, StatePlugin};
use op_state_store::PluginSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use simd_json::OwnedValue as Value;

// =============================================================================
// PLUGIN ENTRY: identity and typed schema seed
// =============================================================================

const PLUGIN_NAME: &str = "ghostbridge";
const PLUGIN_VERSION: &str = "1.0.0";
const PLUGIN_CATEGORY: &str = "network";
const PLUGIN_DESCRIPTION: &str = "Ghostbridge TLS/identity bridge for Ghostrunner UI, gRPC-Web surface, and WireGuard pubkey transport";
const PLUGIN_DISPLAY_NAME: &str = "Ghostbridge";

/// TLS certificate identity carried by the bridge.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.service.ghostbridge.identity.schema@v1"))]
pub struct BridgeIdentity {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_11598","chunk_sha256":"27947e07bcff4730e7c34077e2898b4e23e57a567e09a203e97534daa19366ba","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":900,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"19ed73f0622e3a3b789c97ec372410c01feb2e86d11e61cde8cc584ee0688f4a","st":[54,1000,3],"unstructured":"yes","semantic_type_hint":"public_key"} */ /// WireGuard public key identifying this bridge.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "src.network.ghostbridge.identity.wireguard-pubkey@v1"))]
    pub wireguard_pubkey: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"identity_access","ip":[10,990],"pii":[360,650]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9f12b39d41ced382c2d0ab669df28a3e7979b51817620c30171ee5ebd7fc3110","st":[66,820,3],"unstructured":"yes","semantic_type_hint":"text"} */ /// TLS certificate subject (CN/SAN).
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "src.service.ghostbridge.identity.tls-subject@v1"))]
    pub tls_subject: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"identity_access","ip":[10,990],"pii":[210,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"503ca208e22a92e721fc747fdb071ae437aa8f32f94d9a81bf91f9c8e25006c8","st":[3,680,3],"unstructured":"yes","semantic_type_hint":"collection"} */ /// TLS certificate DNS SANs.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "src.service.ghostbridge.identity.tls-sans@v1"))]
    pub tls_sans: Vec<String>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_b31837cfa6a88670867edd5f_structured-v2_1641","chunk_sha256":"d0ab912dbdb0246596f64f073b117027627304d7693540e2a34c3052e79fddd0","source_sha256":"2669049c8022811243fab135cc9e807212655386d040219b6d24c501d1573da9","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_b31837cfa6a88670867edd5f"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":910,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"bdd60b4f634614268677ba7ec389e3ad4490a1dc996f57328ac5045995054802","st":[68,1000,3],"unstructured":"yes","semantic_type_hint":"timestamp"} */ /// TLS certificate expiration timestamp (ISO 8601).
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "src.service.ghostbridge.identity.tls-expires@v1"))]
    pub tls_expires: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"identity_access","decisions":{"direct_pii":[980,2420],"linkable_pii":[980,2420],"secret":[970,2370]},"ip":[0,1000],"pii":[30,980]},"rubric":"field-context-v5-semantic-choice","secret":"no","semantic_role":"unresolved","source_fingerprint":"d81f00e5e0f1ba7d760e31ec1bd772a1dd46b5ff17d26e74e2a561f6b57f8556","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// Whether the TLS cert was self-signed or CA-issued.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "sch.service.ghostbridge.identity.tls-self-signed@v1"))]
    pub tls_self_signed: bool,
}

/// Ghostrunner — the browser-based bridge administration UI surface.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.service.ghostbridge.ghostrunner.schema@v1"))]
pub struct GhostrunnerSurface {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_fe7910351279eba25ff49be3_structured-v2_734","chunk_sha256":"3b18a6c0e18d1155a42a623ccf30288db886e89280246ec812114a7243e44d91","source_sha256":"1399db7af250941149d22c3d7070d7e5cc0d52c49a6d71ca17e2ea2f8539b3c3","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_fe7910351279eba25ff49be3"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"3a0f5c40f23ccf09a45eed7450fbb7c7787280d09f520b83d733e4207635e311","st":[50,1000,3],"unstructured":"no","semantic_type_hint":"port_number"} */ /// TCP port the Ghostrunner web UI listens on.
    #[serde(default)]
    #[schemars(extend(
        "x-oscal-subid" = "mut.service.ghostbridge.ghostrunner.port@v1"
    ))]
    pub port: u16,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_4282","chunk_sha256":"d971c7461b9f38a2706655d61c513d82274c760775b49a749aefe2ed40df652c","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"9b97e9ae402b8deba020664c59e4f5db7657881bc5a6c90f1f9260b1e6d80917","st":[31,510,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Bind address for the Ghostrunner web UI.
    #[serde(default)]
    #[schemars(extend(
        "x-oscal-subid" = "mut.service.ghostbridge.ghostrunner.bind-addr@v1"
    ))]
    pub bind_addr: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"application_component","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"9b912e5bda3e3572f5f8ac408369b38d77c690b69eae55d38c2cf32534263293","st":[71,760,3],"unstructured":"yes","semantic_type_hint":"uri"} */ /// Base URL path prefix (e.g. "/ghostrunner").
    #[serde(default)]
    #[schemars(extend(
        "x-oscal-subid" = "mut.service.ghostbridge.ghostrunner.path@v1"
    ))]
    pub path: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"application_component","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"05121ac3366791a8bccaf7dc48d38bfb8822afe489d4d161184f132a18a4d1b0","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// True when the Ghostrunner UI is enabled.
    #[serde(default)]
    #[schemars(extend(
        "x-oscal-subid" = "obs.service.ghostbridge.ghostrunner.enabled@v1"
    ))]
    pub enabled: bool,
}

/// A connected bridge endpoint.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.network.ghostbridge.endpoint.schema@v1"))]
pub struct BridgeEndpoint {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_3794","chunk_sha256":"534bdbcdc7381de052b0046ba7778f6dd4846a74860415ef1e8692e1be69bba0","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":630,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"d977b375d2b1755626775093aa51ae4d52e502cbd89de02a1cd5088bc3823ca4","st":[57,900,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Unique endpoint identifier.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.network.ghostbridge.endpoint.id@v1"))]
    pub id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[400,610]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"12ee6e24dfc726ba5fdd48e9b5c272fa638eb582350e4a31f337dd65d04ba8b2","st":[31,550,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Remote address (IP:port).
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.network.ghostbridge.endpoint.address@v1"))]
    pub address: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_bf9e4a606076a9a6ab379d78_structured-v2_5249","chunk_sha256":"2657c2e74ea85e958c02bced35771d7cf63c6073db329f22b0416c9ed0eb68d7","source_sha256":"a408708dcc11c864ebf98e8df9f64c07e0daf778e33f8bd71b40120da3db6a96","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_bf9e4a606076a9a6ab379d78"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"observed_state","source_fingerprint":"c72252b4fc0f2faa6a4ce459b4347a0b5242c459713aef98e30412d9a316dc32","st":[64,960,1],"unstructured":"yes","semantic_type_hint":"status"} */ /// Endpoint status: active, connecting, disconnected.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.network.ghostbridge.endpoint.status@v1"))]
    pub status: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_da610c8e1689cfaee8c9e933_structured-v3_1176","chunk_sha256":"9fdf3be06fffd97ae78bd4b2d72adc0b0fd615ae47bec81c23179c1d881a3a6e","source_sha256":"694a5a3ea7bf1f78af112f5634af33fca9c22f6044c2bc824565876e5126e893","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-172/rev3/json/NIST_SP800-172_rev3_catalog.json","version_id":"ver_da610c8e1689cfaee8c9e933"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":510,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"c7c30224a0f3fd591ccf0d234d61c1c8876996ad4a11e6f07bad99263f2ae311","st":[54,1000,3],"unstructured":"yes","semantic_type_hint":"public_key"} */ /// Peer WireGuard public key.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "src.network.ghostbridge.endpoint.peer-pubkey@v1"))]
    pub peer_pubkey: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9b36fda55c7c22969c68f1f33c7477c38e8da1cd22fd86b9d9ed88bc8333bb32","st":[17,980,3],"unstructured":"no","semantic_type_hint":"duration"} */ /// Connection uptime in seconds.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.network.ghostbridge.endpoint.uptime@v1"))]
    pub uptime_secs: u64,
}

/// Root state for the Ghostbridge plugin.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.service.ghostbridge.state.schema@v1"))]
#[schemars(extend("x-oscal-category" = "network"))]
pub struct GhostbridgeState {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"f810a1f131a00a76ee31e0203cecc5ebbac821cbd2b3ba796cf2f7e322bb09dd","st":[64,960,1],"unstructured":"yes","semantic_type_hint":"status"} */ /// Operational status: active, connecting, error.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.service.ghostbridge.status@v1"))]
    pub status: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_11592","chunk_sha256":"f19153629468a1907ca3f19f6c200a4e94f9785ac6945f799a8f995f1d6cc9d1","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"db08baff2ad855265b61757010cec33d3fa284c7c306d3d53a4598d97566745c","st":[65,1000,3],"unstructured":"yes","semantic_type_hint":"structured_record"} */ /// Observed bridge identity (aggregates TLS + WireGuard state).
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.service.ghostbridge.identity@v1"))]
    pub bridge_identity: BridgeIdentity,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"application_component","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"67d96be9186918678e4b0f4fed2b13d64cd4496eb7228e26a9f87ba666cd8815","st":[65,1000,3],"unstructured":"yes","semantic_type_hint":"structured_record"} */ /// Ghostrunner web UI surface config.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "exp.service.ghostbridge.ghostrunner@v1"))]
    pub ghostrunner: GhostrunnerSurface,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_501fd17bf51db5d87b4098e1_structured-v2_4332","chunk_sha256":"95c790e8497f6a5aeb733fbec56623e8d75bc87334a4c38532505d5f1c240838","source_sha256":"315eab4d8dab69940b20f818f476416be8b990eb18233a0e761b3126a53da626","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_501fd17bf51db5d87b4098e1"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"926a0fb11fd4befbca514acab4a6b0ceee13b3894dc4e31a3b48ebb7b91ff77e","st":[3,960,3],"unstructured":"yes","semantic_type_hint":"collection"} */ /// Connected bridge endpoints.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.network.ghostbridge.endpoints@v1"))]
    pub endpoints: Vec<BridgeEndpoint>,
}

// =============================================================================
// Input / Output types for D-Bus / gRPC methods
// =============================================================================

/// Empty input for read-only Ghostbridge methods.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct EmptyGhostbridgeInput {}

/// Full Ghostbridge state output.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "exp.service.ghostbridge.state.result@v1"))]
pub struct GetStateOutput {
    pub state: GhostbridgeState,
}

/// Bridge identity output.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "obs.service.ghostbridge.identity.result@v1"))]
pub struct GetIdentityOutput {
    pub identity: BridgeIdentity,
}

/// Endpoints list output.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "obs.network.ghostbridge.endpoints.result@v1"))]
pub struct ListEndpointsOutput {
    pub endpoints: Vec<BridgeEndpoint>,
}

/// Ghostrunner surface output.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "obs.service.ghostbridge.ghostrunner.result@v1"))]
pub struct GetGhostrunnerOutput {
    pub ghostrunner: GhostrunnerSurface,
}

// =============================================================================
// PLUGIN BODY
// =============================================================================

pub struct GhostbridgePlugin;

impl Default for GhostbridgePlugin {
    fn default() -> Self {
        Self
    }
}

impl GhostbridgePlugin {
    const DEFAULT_GHOSTRUNNER_PORT: u16 = 8091;
    const DEFAULT_GHOSTRUNNER_BIND: &'static str = "127.0.0.1";
    const DEFAULT_GHOSTRUNNER_PATH: &'static str = "/ghostrunner";

    pub fn new() -> Self {
        Self
    }

    fn env_or(key: &str, fallback: &str) -> String {
        std::env::var(key).unwrap_or_else(|_| fallback.to_string())
    }

    pub fn current_state() -> GhostbridgeState {
        let wg_pubkey = Self::env_or("GHOSTBRIDGE_WG_PUBKEY", "");
        let tls_subject = Self::env_or("GHOSTBRIDGE_TLS_SUBJECT", "ghostbridge.tech");
        let tls_sans = Self::env_or(
            "GHOSTBRIDGE_TLS_SANS",
            "localhost,ghostbridge.tech,3tched.com",
        );
        let tls_expires = Self::env_or("GHOSTBRIDGE_TLS_EXPIRES", "");
        let tls_self_signed = std::env::var("GHOSTBRIDGE_TLS_SELF_SIGNED")
            .map(|v| v == "1" || v == "true")
            .unwrap_or(true);
        let ghostrunner_port: u16 = std::env::var("GHOSTBRIDGE_UI_PORT")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(Self::DEFAULT_GHOSTRUNNER_PORT);
        let ghostrunner_bind = Self::env_or("GHOSTBRIDGE_UI_BIND", Self::DEFAULT_GHOSTRUNNER_BIND);
        let ghostrunner_path = Self::env_or("GHOSTBRIDGE_UI_PATH", Self::DEFAULT_GHOSTRUNNER_PATH);
        let ghostrunner_enabled = std::env::var("GHOSTBRIDGE_UI_ENABLED")
            .map(|v| v == "1" || v == "true")
            .unwrap_or(true);

        GhostbridgeState {
            status: "declared".to_string(),
            bridge_identity: BridgeIdentity {
                wireguard_pubkey: wg_pubkey,
                tls_subject,
                tls_sans: tls_sans.split(',').map(|s| s.trim().to_string()).collect(),
                tls_expires,
                tls_self_signed,
            },
            ghostrunner: GhostrunnerSurface {
                port: ghostrunner_port,
                bind_addr: ghostrunner_bind,
                path: ghostrunner_path,
                enabled: ghostrunner_enabled,
            },
            endpoints: vec![],
        }
    }
}

#[async_trait]
impl StatePlugin for GhostbridgePlugin {
    fn name(&self) -> &str {
        PLUGIN_NAME
    }

    fn version(&self) -> &str {
        PLUGIN_VERSION
    }

    fn schema(&self) -> Option<PluginSchema> {
        let schema = ghostbridge_schema();
        Some(schema.subsidiary(|capability| {
            matches!(
                capability,
                "cap.service.ghostbridge.endpoints.read@v1"
                    | "cap.service.ghostbridge.ghostrunner.read@v1"
                    | "cap.service.ghostbridge.identity.read@v1"
                    | "cap.service.ghostbridge.state.read@v1"
            )
        }))
    }

    async fn calculate_diff(&self, _current: &Value, _desired: &Value) -> Result<StateDiff> {
        Ok(StateDiff {
            plugin: PLUGIN_NAME.to_string(),
            actions: vec![],
            metadata: DiffMetadata {
                timestamp: chrono::Utc::now().timestamp(),
                current_hash: "schema-declared".to_string(),
                desired_hash: "schema-declared".to_string(),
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
            plugin: PLUGIN_NAME.to_string(),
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

// =============================================================================
// PLUGIN EXIT: publish the single PluginSchema contract
// =============================================================================

/// Canonical `ghostbridge` schema derived from [`GhostbridgeState`] via schemars.
pub(crate) fn ghostbridge_schema() -> PluginSchema {
    let root = serde_json::to_value(schemars::schema_for!(GhostbridgeState))
        .expect("schemars schema serializes to JSON");
    let mut schema = super::schemars_adapter::plugin_schema_from_json(
        PLUGIN_NAME,
        PLUGIN_VERSION,
        PLUGIN_DESCRIPTION,
        &root,
    );
    schema.category = PLUGIN_CATEGORY.to_string();
    schema.display_name = Some(PLUGIN_DISPLAY_NAME.to_string());

    if let Ok(state) = simd_json::serde::to_owned_value(GhostbridgePlugin::current_state()) {
        super::schemars_adapter::apply_state_defaults(&mut schema, &state);
        schema.example = Some(state);
    }

    schema.methods.insert(
        "GetState".to_string(),
        method_decl_from_schemars_with_output::<EmptyGhostbridgeInput, GetStateOutput>(
            "GetState",
            op_state_store::SideEffect::Read,
            true,
            "cap.service.ghostbridge.state.read@v1",
            "obs.service.ghostbridge.state.get@v1",
        ),
    );
    schema.methods.insert(
        "GetIdentity".to_string(),
        method_decl_from_schemars_with_output::<EmptyGhostbridgeInput, GetIdentityOutput>(
            "GetIdentity",
            op_state_store::SideEffect::Read,
            true,
            "cap.service.ghostbridge.identity.read@v1",
            "obs.service.ghostbridge.identity.get@v1",
        ),
    );
    schema.methods.insert(
        "ListEndpoints".to_string(),
        method_decl_from_schemars_with_output::<EmptyGhostbridgeInput, ListEndpointsOutput>(
            "ListEndpoints",
            op_state_store::SideEffect::Read,
            true,
            "cap.service.ghostbridge.endpoints.read@v1",
            "obs.network.ghostbridge.endpoints.list@v1",
        ),
    );
    schema.methods.insert(
        "GetGhostrunner".to_string(),
        method_decl_from_schemars_with_output::<EmptyGhostbridgeInput, GetGhostrunnerOutput>(
            "GetGhostrunner",
            op_state_store::SideEffect::Read,
            true,
            "cap.service.ghostbridge.ghostrunner.read@v1",
            "obs.service.ghostbridge.ghostrunner.get@v1",
        ),
    );

    schema.capabilities.insert(
        "cap.service.ghostbridge.state.read@v1".to_string(),
        op_state_store::CapabilityDecl {
            id: "cap.service.ghostbridge.state.read@v1".to_string(),
            description: "Grants: GetState.".to_string(),
        },
    );
    schema.capabilities.insert(
        "cap.service.ghostbridge.identity.read@v1".to_string(),
        op_state_store::CapabilityDecl {
            id: "cap.service.ghostbridge.identity.read@v1".to_string(),
            description: "Grants: GetIdentity.".to_string(),
        },
    );
    schema.capabilities.insert(
        "cap.service.ghostbridge.endpoints.read@v1".to_string(),
        op_state_store::CapabilityDecl {
            id: "cap.service.ghostbridge.endpoints.read@v1".to_string(),
            description: "Grants: ListEndpoints.".to_string(),
        },
    );
    schema.capabilities.insert(
        "cap.service.ghostbridge.ghostrunner.read@v1".to_string(),
        op_state_store::CapabilityDecl {
            id: "cap.service.ghostbridge.ghostrunner.read@v1".to_string(),
            description: "Grants: GetGhostrunner.".to_string(),
        },
    );

    schema
}

/// Public accessor for crates that embed the Ghostbridge plugin contract.
pub fn ghostbridge_plugin_schema() -> PluginSchema {
    ghostbridge_schema()
}

/// Plugin-owned method dispatch for the Ghostbridge D-Bus/gRPC surface.
///
/// Keeping these handlers beside the schema makes the contract executable:
/// every method declared by [`ghostbridge_schema`] has a domain result instead
/// of falling through to the bridge's generic argument echo.
pub fn dispatch_ghostbridge_method(method: &str, state: &GhostbridgeState) -> Result<JsonValue> {
    match method {
        "GetState" => Ok(serde_json::json!({ "state": state })),
        "GetIdentity" => Ok(serde_json::json!({
            "identity": &state.bridge_identity
        })),
        "ListEndpoints" => Ok(serde_json::json!({
            "endpoints": &state.endpoints
        })),
        "GetGhostrunner" => Ok(serde_json::json!({
            "ghostrunner": &state.ghostrunner
        })),
        other => Err(anyhow::anyhow!(
            "ghostbridge method is not declared: {other}"
        )),
    }
}

// Self-registration: the plugin registry discovers this via inventory
// (single source of the catalog; no central dispatch list).
inventory::submit! {
    crate::default_registry::PluginReg::new(PLUGIN_NAME, |_ctx| std::sync::Arc::new(GhostbridgePlugin::new()))
}

// =============================================================================
// TESTS
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state_plugins::common::oscal::validate_subid;

    fn collect_subids(node: &serde_json::Value, out: &mut Vec<String>) {
        if let Some(subid) = node
            .get("x-oscal-subid")
            .and_then(serde_json::Value::as_str)
        {
            out.push(subid.to_string());
        }
        if let Some(obj) = node.as_object() {
            for v in obj.values() {
                collect_subids(v, out);
            }
        }
        if let Some(arr) = node.as_array() {
            for v in arr {
                collect_subids(v, out);
            }
        }
    }

    #[test]
    fn all_subids_are_valid() {
        let raw = serde_json::to_value(schemars::schema_for!(GhostbridgeState)).unwrap();
        let mut subids = Vec::new();
        collect_subids(&raw, &mut subids);
        assert!(!subids.is_empty(), "expected at least one x-oscal-subid");
        for subid in subids {
            validate_subid(&subid).unwrap_or_else(|_| panic!("invalid subid: {subid}"));
        }
    }

    #[test]
    fn public_schema_accessor_returns_ghostbridge_schema() {
        let schema = ghostbridge_plugin_schema();
        assert_eq!(schema.name, PLUGIN_NAME);
        assert_eq!(schema.version, PLUGIN_VERSION);
        assert_eq!(schema.display_name, Some(PLUGIN_DISPLAY_NAME.to_string()));
        assert_eq!(schema.methods.len(), 4);
    }

    #[test]
    fn current_state_has_defaults() {
        let state = GhostbridgePlugin::current_state();
        assert_eq!(state.status, "declared");
        assert_eq!(state.ghostrunner.port, 8091);
        assert_eq!(state.ghostrunner.path, "/ghostrunner");
    }

    #[test]
    fn every_declared_method_returns_concrete_state_values() {
        let mut state = GhostbridgePlugin::current_state();
        state.bridge_identity.wireguard_pubkey = "warp-decoy-pubkey".to_string();
        state.bridge_identity.tls_expires = "2026-12-31T00:00:00Z".to_string();
        state.endpoints.push(BridgeEndpoint {
            id: "endpoint-1".to_string(),
            address: "198.51.100.10:443".to_string(),
            status: "active".to_string(),
            peer_pubkey: "peer-key".to_string(),
            uptime_secs: 42,
        });

        let get_state = dispatch_ghostbridge_method("GetState", &state).unwrap();
        assert_eq!(get_state["state"]["status"], "declared");
        assert_eq!(
            get_state["state"]["bridge_identity"]["wireguard_pubkey"],
            "warp-decoy-pubkey"
        );
        assert_eq!(get_state["state"]["endpoints"][0]["id"], "endpoint-1");

        let identity = dispatch_ghostbridge_method("GetIdentity", &state).unwrap();
        assert_eq!(
            identity["identity"]["wireguard_pubkey"],
            "warp-decoy-pubkey"
        );
        assert_eq!(identity["identity"]["tls_subject"], "ghostbridge.tech");
        assert_eq!(identity["identity"]["tls_expires"], "2026-12-31T00:00:00Z");

        let endpoints = dispatch_ghostbridge_method("ListEndpoints", &state).unwrap();
        assert_eq!(endpoints["endpoints"].as_array().unwrap().len(), 1);
        assert_eq!(endpoints["endpoints"][0]["address"], "198.51.100.10:443");
        assert_eq!(endpoints["endpoints"][0]["status"], "active");
        assert_eq!(endpoints["endpoints"][0]["uptime_secs"], 42);

        let ghostrunner = dispatch_ghostbridge_method("GetGhostrunner", &state).unwrap();
        assert_eq!(ghostrunner["ghostrunner"]["port"], 8091);
        assert_eq!(ghostrunner["ghostrunner"]["bind_addr"], "127.0.0.1");
        assert_eq!(ghostrunner["ghostrunner"]["path"], "/ghostrunner");
        assert_eq!(ghostrunner["ghostrunner"]["enabled"], true);
    }

    #[test]
    fn undeclared_method_is_rejected() {
        let error = dispatch_ghostbridge_method("NotDeclared", &GhostbridgePlugin::current_state())
            .unwrap_err();
        assert!(error.to_string().contains("not declared"));
    }
}

// Source-owned Jev field context. Candidate classifications require review.
inventory::submit! {
    op_blob::field_context::PluginFieldContexts {
        plugin_id: "ghostbridge",
        contract_sha256: "bfa55c3e93348b81cdeeb7aa133b2d97fe5a571fa99bc29db69eec7b41c05346",
        annotations_json: r####"{
"group#19ed73f0622e3a3b789c97ec372410c01feb2e86d11e61cde8cc584ee0688f4a":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_11598","chunk_sha256":"27947e07bcff4730e7c34077e2898b4e23e57a567e09a203e97534daa19366ba","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":900,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"19ed73f0622e3a3b789c97ec372410c01feb2e86d11e61cde8cc584ee0688f4a","st":[54,1000,3],"unstructured":"yes","targets":["method_result:GetIdentity#/methods/GetIdentity/returns/$defs/BridgeIdentity/properties/wireguard_pubkey","method_result:GetState#/methods/GetState/returns/$defs/BridgeIdentity/properties/wireguard_pubkey","state#/fields/bridge_identity/field_type/object/wireguard_pubkey"]},
"group#9f12b39d41ced382c2d0ab669df28a3e7979b51817620c30171ee5ebd7fc3110":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"identity_access","ip":[10,990],"pii":[360,650]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9f12b39d41ced382c2d0ab669df28a3e7979b51817620c30171ee5ebd7fc3110","st":[66,820,3],"unstructured":"yes","targets":["method_result:GetIdentity#/methods/GetIdentity/returns/$defs/BridgeIdentity/properties/tls_subject","method_result:GetState#/methods/GetState/returns/$defs/BridgeIdentity/properties/tls_subject","state#/fields/bridge_identity/field_type/object/tls_subject"]},
"group#503ca208e22a92e721fc747fdb071ae437aa8f32f94d9a81bf91f9c8e25006c8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"identity_access","ip":[10,990],"pii":[210,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"503ca208e22a92e721fc747fdb071ae437aa8f32f94d9a81bf91f9c8e25006c8","st":[3,680,3],"unstructured":"yes","targets":["method_result:GetIdentity#/methods/GetIdentity/returns/$defs/BridgeIdentity/properties/tls_sans","method_result:GetState#/methods/GetState/returns/$defs/BridgeIdentity/properties/tls_sans","state#/fields/bridge_identity/field_type/object/tls_sans"]},
"group#bdd60b4f634614268677ba7ec389e3ad4490a1dc996f57328ac5045995054802":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_b31837cfa6a88670867edd5f_structured-v2_1641","chunk_sha256":"d0ab912dbdb0246596f64f073b117027627304d7693540e2a34c3052e79fddd0","source_sha256":"2669049c8022811243fab135cc9e807212655386d040219b6d24c501d1573da9","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_b31837cfa6a88670867edd5f"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":910,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"bdd60b4f634614268677ba7ec389e3ad4490a1dc996f57328ac5045995054802","st":[68,1000,3],"unstructured":"yes","targets":["method_result:GetIdentity#/methods/GetIdentity/returns/$defs/BridgeIdentity/properties/tls_expires","method_result:GetState#/methods/GetState/returns/$defs/BridgeIdentity/properties/tls_expires","state#/fields/bridge_identity/field_type/object/tls_expires"]},
"group#d81f00e5e0f1ba7d760e31ec1bd772a1dd46b5ff17d26e74e2a561f6b57f8556":{"direct_pii":"no","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"identity_access","decisions":{"direct_pii":[980,2420],"linkable_pii":[980,2420],"secret":[970,2370]},"ip":[0,1000],"pii":[30,980]},"rubric":"field-context-v5-semantic-choice","secret":"no","semantic_role":"unresolved","source_fingerprint":"d81f00e5e0f1ba7d760e31ec1bd772a1dd46b5ff17d26e74e2a561f6b57f8556","st":[1,1000,3],"unstructured":"no","targets":["method_result:GetIdentity#/methods/GetIdentity/returns/$defs/BridgeIdentity/properties/tls_self_signed","method_result:GetState#/methods/GetState/returns/$defs/BridgeIdentity/properties/tls_self_signed","state#/fields/bridge_identity/field_type/object/tls_self_signed"]},
"group#3a0f5c40f23ccf09a45eed7450fbb7c7787280d09f520b83d733e4207635e311":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_fe7910351279eba25ff49be3_structured-v2_734","chunk_sha256":"3b18a6c0e18d1155a42a623ccf30288db886e89280246ec812114a7243e44d91","source_sha256":"1399db7af250941149d22c3d7070d7e5cc0d52c49a6d71ca17e2ea2f8539b3c3","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_fe7910351279eba25ff49be3"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"3a0f5c40f23ccf09a45eed7450fbb7c7787280d09f520b83d733e4207635e311","st":[50,1000,3],"unstructured":"no","targets":["method_result:GetGhostrunner#/methods/GetGhostrunner/returns/$defs/GhostrunnerSurface/properties/port","method_result:GetState#/methods/GetState/returns/$defs/GhostrunnerSurface/properties/port","state#/fields/ghostrunner/field_type/object/port"]},
"group#9b97e9ae402b8deba020664c59e4f5db7657881bc5a6c90f1f9260b1e6d80917":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_4282","chunk_sha256":"d971c7461b9f38a2706655d61c513d82274c760775b49a749aefe2ed40df652c","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"9b97e9ae402b8deba020664c59e4f5db7657881bc5a6c90f1f9260b1e6d80917","st":[31,510,3],"unstructured":"yes","targets":["method_result:GetGhostrunner#/methods/GetGhostrunner/returns/$defs/GhostrunnerSurface/properties/bind_addr","method_result:GetState#/methods/GetState/returns/$defs/GhostrunnerSurface/properties/bind_addr","state#/fields/ghostrunner/field_type/object/bind_addr"]},
"group#9b912e5bda3e3572f5f8ac408369b38d77c690b69eae55d38c2cf32534263293":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"application_component","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"9b912e5bda3e3572f5f8ac408369b38d77c690b69eae55d38c2cf32534263293","st":[71,760,3],"unstructured":"yes","targets":["method_result:GetGhostrunner#/methods/GetGhostrunner/returns/$defs/GhostrunnerSurface/properties/path","method_result:GetState#/methods/GetState/returns/$defs/GhostrunnerSurface/properties/path","state#/fields/ghostrunner/field_type/object/path"]},
"group#05121ac3366791a8bccaf7dc48d38bfb8822afe489d4d161184f132a18a4d1b0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"application_component","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"05121ac3366791a8bccaf7dc48d38bfb8822afe489d4d161184f132a18a4d1b0","st":[1,1000,3],"unstructured":"no","targets":["method_result:GetGhostrunner#/methods/GetGhostrunner/returns/$defs/GhostrunnerSurface/properties/enabled","method_result:GetState#/methods/GetState/returns/$defs/GhostrunnerSurface/properties/enabled","state#/fields/ghostrunner/field_type/object/enabled"]},
"group#d977b375d2b1755626775093aa51ae4d52e502cbd89de02a1cd5088bc3823ca4":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_3794","chunk_sha256":"534bdbcdc7381de052b0046ba7778f6dd4846a74860415ef1e8692e1be69bba0","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":630,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"d977b375d2b1755626775093aa51ae4d52e502cbd89de02a1cd5088bc3823ca4","st":[57,900,3],"unstructured":"yes","targets":["method_result:GetState#/methods/GetState/returns/$defs/BridgeEndpoint/properties/id","method_result:ListEndpoints#/methods/ListEndpoints/returns/$defs/BridgeEndpoint/properties/id","state#/fields/endpoints/field_type/array/object/id"]},
"group#12ee6e24dfc726ba5fdd48e9b5c272fa638eb582350e4a31f337dd65d04ba8b2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[400,610]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"12ee6e24dfc726ba5fdd48e9b5c272fa638eb582350e4a31f337dd65d04ba8b2","st":[31,550,3],"unstructured":"yes","targets":["method_result:GetState#/methods/GetState/returns/$defs/BridgeEndpoint/properties/address","method_result:ListEndpoints#/methods/ListEndpoints/returns/$defs/BridgeEndpoint/properties/address","state#/fields/endpoints/field_type/array/object/address"]},
"group#c72252b4fc0f2faa6a4ce459b4347a0b5242c459713aef98e30412d9a316dc32":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_bf9e4a606076a9a6ab379d78_structured-v2_5249","chunk_sha256":"2657c2e74ea85e958c02bced35771d7cf63c6073db329f22b0416c9ed0eb68d7","source_sha256":"a408708dcc11c864ebf98e8df9f64c07e0daf778e33f8bd71b40120da3db6a96","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_bf9e4a606076a9a6ab379d78"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"observed_state","source_fingerprint":"c72252b4fc0f2faa6a4ce459b4347a0b5242c459713aef98e30412d9a316dc32","st":[64,960,1],"unstructured":"yes","targets":["method_result:GetState#/methods/GetState/returns/$defs/BridgeEndpoint/properties/status","method_result:ListEndpoints#/methods/ListEndpoints/returns/$defs/BridgeEndpoint/properties/status","state#/fields/endpoints/field_type/array/object/status"]},
"group#c7c30224a0f3fd591ccf0d234d61c1c8876996ad4a11e6f07bad99263f2ae311":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_da610c8e1689cfaee8c9e933_structured-v3_1176","chunk_sha256":"9fdf3be06fffd97ae78bd4b2d72adc0b0fd615ae47bec81c23179c1d881a3a6e","source_sha256":"694a5a3ea7bf1f78af112f5634af33fca9c22f6044c2bc824565876e5126e893","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-172/rev3/json/NIST_SP800-172_rev3_catalog.json","version_id":"ver_da610c8e1689cfaee8c9e933"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":510,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"c7c30224a0f3fd591ccf0d234d61c1c8876996ad4a11e6f07bad99263f2ae311","st":[54,1000,3],"unstructured":"yes","targets":["method_result:GetState#/methods/GetState/returns/$defs/BridgeEndpoint/properties/peer_pubkey","method_result:ListEndpoints#/methods/ListEndpoints/returns/$defs/BridgeEndpoint/properties/peer_pubkey","state#/fields/endpoints/field_type/array/object/peer_pubkey"]},
"group#9b36fda55c7c22969c68f1f33c7477c38e8da1cd22fd86b9d9ed88bc8333bb32":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9b36fda55c7c22969c68f1f33c7477c38e8da1cd22fd86b9d9ed88bc8333bb32","st":[17,980,3],"unstructured":"no","targets":["method_result:GetState#/methods/GetState/returns/$defs/BridgeEndpoint/properties/uptime_secs","method_result:ListEndpoints#/methods/ListEndpoints/returns/$defs/BridgeEndpoint/properties/uptime_secs","state#/fields/endpoints/field_type/array/object/uptime_secs"]},
"group#f810a1f131a00a76ee31e0203cecc5ebbac821cbd2b3ba796cf2f7e322bb09dd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"f810a1f131a00a76ee31e0203cecc5ebbac821cbd2b3ba796cf2f7e322bb09dd","st":[64,960,1],"unstructured":"yes","targets":["method_result:GetState#/methods/GetState/returns/$defs/GhostbridgeState/properties/status","state#/fields/status"]},
"group#db08baff2ad855265b61757010cec33d3fa284c7c306d3d53a4598d97566745c":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_11592","chunk_sha256":"f19153629468a1907ca3f19f6c200a4e94f9785ac6945f799a8f995f1d6cc9d1","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"db08baff2ad855265b61757010cec33d3fa284c7c306d3d53a4598d97566745c","st":[65,1000,3],"unstructured":"yes","targets":["method_result:GetState#/methods/GetState/returns/$defs/GhostbridgeState/properties/bridge_identity","state#/fields/bridge_identity"]},
"group#67d96be9186918678e4b0f4fed2b13d64cd4496eb7228e26a9f87ba666cd8815":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"application_component","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"67d96be9186918678e4b0f4fed2b13d64cd4496eb7228e26a9f87ba666cd8815","st":[65,1000,3],"unstructured":"yes","targets":["method_result:GetState#/methods/GetState/returns/$defs/GhostbridgeState/properties/ghostrunner","state#/fields/ghostrunner"]},
"group#926a0fb11fd4befbca514acab4a6b0ceee13b3894dc4e31a3b48ebb7b91ff77e":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_501fd17bf51db5d87b4098e1_structured-v2_4332","chunk_sha256":"95c790e8497f6a5aeb733fbec56623e8d75bc87334a4c38532505d5f1c240838","source_sha256":"315eab4d8dab69940b20f818f476416be8b990eb18233a0e761b3126a53da626","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_501fd17bf51db5d87b4098e1"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"926a0fb11fd4befbca514acab4a6b0ceee13b3894dc4e31a3b48ebb7b91ff77e","st":[3,960,3],"unstructured":"yes","targets":["method_result:GetState#/methods/GetState/returns/$defs/GhostbridgeState/properties/endpoints","state#/fields/endpoints"]},
"group#798f576e288e617f0fefe4d2daba32626b8c033e2c303d20b2bce5307a7a03f2":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"identity_access","ip":[10,990],"pii":[160,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"798f576e288e617f0fefe4d2daba32626b8c033e2c303d20b2bce5307a7a03f2","st":[16,280,3],"unstructured":"yes","targets":["state#/fields/bridge_identity/field_type/object/tls_sans/field_type/array"]},
"group#e631557f4850d02b53e442e884f64f366176d112a4202398d9e255e33d668f77":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"infrastructure","ip":[30,970],"pii":[210,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e631557f4850d02b53e442e884f64f366176d112a4202398d9e255e33d668f77","st":[3,960,3],"unstructured":"yes","targets":["state#/fields/endpoints/field_type/array"]},
"group#7ebe6a13304849f6899151c636082ac461ad9e8bc9c262ab2382c942685b7585":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"code_schema","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7ebe6a13304849f6899151c636082ac461ad9e8bc9c262ab2382c942685b7585","st":[65,1000,2],"unstructured":"no","targets":["method_input:GetGhostrunner#/methods/GetGhostrunner/args"]},
"group#2ce7f2b9e0a1993a833792658d39a5be341bb7bad0f4078602bb594293200328":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"application_component","ip":[30,970],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2ce7f2b9e0a1993a833792658d39a5be341bb7bad0f4078602bb594293200328","st":[65,1000,2],"unstructured":"yes","targets":["method_result:GetGhostrunner#/methods/GetGhostrunner/returns"]},
"group#835fb738505ed555433fc7773e6b93b3c969140d7496af5859f17da67e11074b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"application_component","ip":[50,960],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"835fb738505ed555433fc7773e6b93b3c969140d7496af5859f17da67e11074b","st":[65,1000,3],"unstructured":"yes","targets":["method_result:GetGhostrunner#/methods/GetGhostrunner/returns/$defs/GhostrunnerSurface","method_result:GetState#/methods/GetState/returns/$defs/GhostrunnerSurface"]},
"group#95bda762b4548255d33b882f1929fd286053d848854074fca3851681f50e735f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"application_component","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"95bda762b4548255d33b882f1929fd286053d848854074fca3851681f50e735f","st":[65,800,3],"unstructured":"yes","targets":["method_result:GetGhostrunner#/methods/GetGhostrunner/returns/properties/ghostrunner"]},
"group#ce35c3ceaa6c00cc507043a73796f569f2a29a67970df46850d96ce779a9a9d5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"structural_metadata","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ce35c3ceaa6c00cc507043a73796f569f2a29a67970df46850d96ce779a9a9d5","st":[65,1000,2],"unstructured":"no","targets":["method_input:GetIdentity#/methods/GetIdentity/args"]},
"group#f339081bb079e9de3286789a66584742ced660d1a419ded94aa33bcd1cb21233":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_5117","chunk_sha256":"119499bb610b8286e86241bbcc244225fd6a01f59571a5837c24274dd8c25186","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"f339081bb079e9de3286789a66584742ced660d1a419ded94aa33bcd1cb21233","st":[65,1000,2],"unstructured":"yes","targets":["method_result:GetIdentity#/methods/GetIdentity/returns"]},
"group#a67fb4418bb89e626857f13c8b5d92ecb13082fd7d7ef8f03885b6fb644beeca":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_11455","chunk_sha256":"6ce3d4cbc7fc484246b75b1fafd74c844cb64656955866c2144b5010ce2266d7","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"a67fb4418bb89e626857f13c8b5d92ecb13082fd7d7ef8f03885b6fb644beeca","st":[65,860,3],"unstructured":"yes","targets":["method_result:GetIdentity#/methods/GetIdentity/returns/$defs/BridgeIdentity","method_result:GetState#/methods/GetState/returns/$defs/BridgeIdentity"]},
"group#087905f83c30cc8e6b5fdae9cd1ab237a49c346e569e62940aead59739288383":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"identity_access","ip":[20,990],"pii":[250,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"087905f83c30cc8e6b5fdae9cd1ab237a49c346e569e62940aead59739288383","st":[16,350,3],"unstructured":"yes","targets":["method_result:GetIdentity#/methods/GetIdentity/returns/$defs/BridgeIdentity/properties/tls_sans/items","method_result:GetState#/methods/GetState/returns/$defs/BridgeIdentity/properties/tls_sans/items"]},
"group#0901e2ce46086afe679148a5867935e10dd5f6f9a13790019727b2c556048d01":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"identity_access","ip":[20,990],"pii":[210,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0901e2ce46086afe679148a5867935e10dd5f6f9a13790019727b2c556048d01","st":[65,780,3],"unstructured":"yes","targets":["method_result:GetIdentity#/methods/GetIdentity/returns/properties/identity"]},
"group#d320cf0e28b9e5dec87b97c6e4df7f2cf2c8e759058aa3366d075d3be4ae6e3b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"code_schema","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d320cf0e28b9e5dec87b97c6e4df7f2cf2c8e759058aa3366d075d3be4ae6e3b","st":[65,1000,2],"unstructured":"no","targets":["method_input:GetState#/methods/GetState/args"]},
"group#98480222ce8a6a9785edb7dbdeaebe1f4fa27ff73a07be9d78544b5771e5b4c4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":260,"context":"application_component","ip":[70,930],"pii":[320,690]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"98480222ce8a6a9785edb7dbdeaebe1f4fa27ff73a07be9d78544b5771e5b4c4","st":[65,1000,2],"unstructured":"yes","targets":["method_result:GetState#/methods/GetState/returns"]},
"group#baef27886da52dbfe5ef7a2f9f3c0041c3f0998026eca6b10dedbf074a804289":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"code_schema","ip":[30,970],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"baef27886da52dbfe5ef7a2f9f3c0041c3f0998026eca6b10dedbf074a804289","st":[65,960,3],"unstructured":"yes","targets":["method_result:GetState#/methods/GetState/returns/$defs/BridgeEndpoint","method_result:ListEndpoints#/methods/ListEndpoints/returns/$defs/BridgeEndpoint"]},
"group#8853b5b332c432522241c383c0db997f9a4c0144dad34bf344a3c9803971b5c5":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"code_schema","ip":[40,970],"pii":[250,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8853b5b332c432522241c383c0db997f9a4c0144dad34bf344a3c9803971b5c5","st":[65,990,3],"unstructured":"yes","targets":["method_result:GetState#/methods/GetState/returns/$defs/GhostbridgeState"]},
"group#019fb9d281555fa654be694e2bb0274f90883af8918ecb9e664b8fc12e75c3eb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"structural_metadata","ip":[20,980],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"019fb9d281555fa654be694e2bb0274f90883af8918ecb9e664b8fc12e75c3eb","st":[59,1000,2],"unstructured":"yes","targets":["method_result:GetState#/methods/GetState/returns/$defs/GhostbridgeState/properties/endpoints/items"]},
"group#14dc663ea5060fc40ec6ecbb18ff3fd84eff798b5204cc5c31fc255104008855":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"application_component","ip":[50,960],"pii":[320,690]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"14dc663ea5060fc40ec6ecbb18ff3fd84eff798b5204cc5c31fc255104008855","st":[65,520,3],"unstructured":"yes","targets":["method_result:GetState#/methods/GetState/returns/properties/state"]},
"group#a3667a071a49f14d56cd8369e27ea5f39e7f9a7f187414a7e5c88b45453cd944":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a3667a071a49f14d56cd8369e27ea5f39e7f9a7f187414a7e5c88b45453cd944","st":[65,1000,2],"unstructured":"no","targets":["method_input:ListEndpoints#/methods/ListEndpoints/args"]},
"group#692cb071e813838026bc6fad30e88d6edef84baf101fb3bf9a2019456de0deb6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"infrastructure","ip":[30,980],"pii":[140,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"692cb071e813838026bc6fad30e88d6edef84baf101fb3bf9a2019456de0deb6","st":[65,1000,2],"unstructured":"yes","targets":["method_result:ListEndpoints#/methods/ListEndpoints/returns"]},
"group#10de7c27d6beaf27360ff6130f8e00e5009aee61c858a750b11450de11010a27":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"infrastructure","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"10de7c27d6beaf27360ff6130f8e00e5009aee61c858a750b11450de11010a27","st":[3,990,3],"unstructured":"yes","targets":["method_result:ListEndpoints#/methods/ListEndpoints/returns/properties/endpoints"]},
"group#e55012dc835865d5f2dcce51b2662b1d5c9dbc5881d2be1174834f83d74f4658":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"structural_metadata","ip":[20,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e55012dc835865d5f2dcce51b2662b1d5c9dbc5881d2be1174834f83d74f4658","st":[59,1000,2],"unstructured":"yes","targets":["method_result:ListEndpoints#/methods/ListEndpoints/returns/properties/endpoints/items"]}
}"####,
    }
}
// End source-owned Jev field context.
