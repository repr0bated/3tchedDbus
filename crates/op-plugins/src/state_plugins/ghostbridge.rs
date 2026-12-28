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
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_11598","chunk_sha256":"27947e07bcff4730e7c34077e2898b4e23e57a567e09a203e97534daa19366ba","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":900,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"a1f511dd7b9fe498589012699b97ef178f6589a8305cb1cd0b5a06d611b2ae23","st":[54,1000,3],"unstructured":"yes","semantic_type_hint":"public_key"} */ /// WireGuard public key identifying this bridge.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "src.network.ghostbridge.identity.wireguard-pubkey@v1"))]
    pub wireguard_pubkey: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"identity_access","ip":[10,990],"pii":[360,650]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2dbce1aae0dc93486d1349e62b324288a796c7e6d7eae0bcb0d62af097281c34","st":[66,820,3],"unstructured":"yes","semantic_type_hint":"text"} */ /// TLS certificate subject (CN/SAN).
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "src.service.ghostbridge.identity.tls-subject@v1"))]
    pub tls_subject: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"identity_access","ip":[10,990],"pii":[210,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"8fa01d2c901ae8dbc3b728837754de0a273ebbc27ab99ede6df48ac174229c35","st":[3,680,3],"unstructured":"yes","semantic_type_hint":"collection"} */ /// TLS certificate DNS SANs.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "src.service.ghostbridge.identity.tls-sans@v1"))]
    pub tls_sans: Vec<String>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_b31837cfa6a88670867edd5f_structured-v2_1641","chunk_sha256":"d0ab912dbdb0246596f64f073b117027627304d7693540e2a34c3052e79fddd0","source_sha256":"2669049c8022811243fab135cc9e807212655386d040219b6d24c501d1573da9","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_b31837cfa6a88670867edd5f"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":910,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"840efb4b9aa78c38facdf7617cced660832b695b84259b717a88118c6ac0bbe9","st":[68,1000,3],"unstructured":"yes","semantic_type_hint":"timestamp"} */ /// TLS certificate expiration timestamp (ISO 8601).
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "src.service.ghostbridge.identity.tls-expires@v1"))]
    pub tls_expires: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"identity_access","decisions":{"direct_pii":[980,2420],"linkable_pii":[980,2420],"secret":[970,2370]},"ip":[0,1000],"pii":[30,980]},"rubric":"field-context-v5-semantic-choice","secret":"no","semantic_role":"unresolved","source_fingerprint":"0d5113f14146f5c63c332bc1fcee62cb67258cdf5b123356ff0ee81ac12b4af8","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// Whether the TLS cert was self-signed or CA-issued.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "sch.service.ghostbridge.identity.tls-self-signed@v1"))]
    pub tls_self_signed: bool,
}

/// Ghostrunner — the browser-based bridge administration UI surface.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.service.ghostbridge.ghostrunner.schema@v1"))]
pub struct GhostrunnerSurface {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_fe7910351279eba25ff49be3_structured-v2_734","chunk_sha256":"3b18a6c0e18d1155a42a623ccf30288db886e89280246ec812114a7243e44d91","source_sha256":"1399db7af250941149d22c3d7070d7e5cc0d52c49a6d71ca17e2ea2f8539b3c3","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_fe7910351279eba25ff49be3"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"b41df9dbed06e5311ea55eb82fcc4b798c6eb37f0b55361848a000d6f0d5c66b","st":[50,1000,3],"unstructured":"no","semantic_type_hint":"port_number"} */ /// TCP port the Ghostrunner web UI listens on.
    #[serde(default)]
    #[schemars(extend(
        "x-oscal-subid" = "mut.service.ghostbridge.ghostrunner.port@v1"
    ))]
    pub port: u16,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_4282","chunk_sha256":"d971c7461b9f38a2706655d61c513d82274c760775b49a749aefe2ed40df652c","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"79d4b7a02c87b8494ea6256fb2ea3a8dc0a0935491842ab53805da9c6af9191c","st":[31,510,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Bind address for the Ghostrunner web UI.
    #[serde(default)]
    #[schemars(extend(
        "x-oscal-subid" = "mut.service.ghostbridge.ghostrunner.bind-addr@v1"
    ))]
    pub bind_addr: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"application_component","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"92821eb245676513f26228bbe754a76bb0ed4d384648141d599bf950299256c3","st":[71,760,3],"unstructured":"yes","semantic_type_hint":"uri"} */ /// Base URL path prefix (e.g. "/ghostrunner").
    #[serde(default)]
    #[schemars(extend(
        "x-oscal-subid" = "mut.service.ghostbridge.ghostrunner.path@v1"
    ))]
    pub path: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"application_component","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"593c7dbe6348a5c7f459c3797ec0af07ec229e8e3a0305adf535302cb13a2299","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// True when the Ghostrunner UI is enabled.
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
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_3794","chunk_sha256":"534bdbcdc7381de052b0046ba7778f6dd4846a74860415ef1e8692e1be69bba0","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":630,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"8d2882c00aaac97216df10051f8c5902a6af480e8dacb284912a5ad90487052b","st":[57,900,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Unique endpoint identifier.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.network.ghostbridge.endpoint.id@v1"))]
    pub id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[400,610]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e872d557cb9452ba506991a57a29fe1b7ad6c587882de225919ae6298fbed0c5","st":[31,550,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Remote address (IP:port).
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.network.ghostbridge.endpoint.address@v1"))]
    pub address: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_bf9e4a606076a9a6ab379d78_structured-v2_5249","chunk_sha256":"2657c2e74ea85e958c02bced35771d7cf63c6073db329f22b0416c9ed0eb68d7","source_sha256":"a408708dcc11c864ebf98e8df9f64c07e0daf778e33f8bd71b40120da3db6a96","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_bf9e4a606076a9a6ab379d78"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"observed_state","source_fingerprint":"e308689bf419219aa5c166c2f0d9f32ccfa40c0ce1fc4fde51dce94399689ccb","st":[64,960,1],"unstructured":"yes","semantic_type_hint":"status"} */ /// Endpoint status: active, connecting, disconnected.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.network.ghostbridge.endpoint.status@v1"))]
    pub status: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_da610c8e1689cfaee8c9e933_structured-v3_1176","chunk_sha256":"9fdf3be06fffd97ae78bd4b2d72adc0b0fd615ae47bec81c23179c1d881a3a6e","source_sha256":"694a5a3ea7bf1f78af112f5634af33fca9c22f6044c2bc824565876e5126e893","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-172/rev3/json/NIST_SP800-172_rev3_catalog.json","version_id":"ver_da610c8e1689cfaee8c9e933"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":510,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"042e01febd31a9c92a82037e8e329d240df8854227eb2590f2bd81adacb88d27","st":[54,1000,3],"unstructured":"yes","semantic_type_hint":"public_key"} */ /// Peer WireGuard public key.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "src.network.ghostbridge.endpoint.peer-pubkey@v1"))]
    pub peer_pubkey: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e3b40317a10e17fe5a3037c6ff61843a95aa2b72be743f4f763ad095d6eafe6d","st":[17,980,3],"unstructured":"no","semantic_type_hint":"duration"} */ /// Connection uptime in seconds.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.network.ghostbridge.endpoint.uptime@v1"))]
    pub uptime_secs: u64,
}

/// Root state for the Ghostbridge plugin.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.service.ghostbridge.state.schema@v1"))]
#[schemars(extend("x-oscal-category" = "network"))]
pub struct GhostbridgeState {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"dce70c2c9ba3690f42ff44fbe860b1be9c06b4f6debe9ce354c16f79edd6740e","st":[64,960,1],"unstructured":"yes","semantic_type_hint":"status"} */ /// Operational status: active, connecting, error.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.service.ghostbridge.status@v1"))]
    pub status: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_11592","chunk_sha256":"f19153629468a1907ca3f19f6c200a4e94f9785ac6945f799a8f995f1d6cc9d1","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"80ce979b767cc5e8719381951b861c874c8508fb71d106ad1f2294eaf38b56d5","st":[65,1000,3],"unstructured":"yes","semantic_type_hint":"structured_record"} */ /// Observed bridge identity (aggregates TLS + WireGuard state).
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.service.ghostbridge.identity@v1"))]
    pub bridge_identity: BridgeIdentity,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"application_component","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"91e02843a6a79611e966ac4ef15bfcc05348f9e861ec083a15aa608b6eead299","st":[65,1000,3],"unstructured":"yes","semantic_type_hint":"structured_record"} */ /// Ghostrunner web UI surface config.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "exp.service.ghostbridge.ghostrunner@v1"))]
    pub ghostrunner: GhostrunnerSurface,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_501fd17bf51db5d87b4098e1_structured-v2_4332","chunk_sha256":"95c790e8497f6a5aeb733fbec56623e8d75bc87334a4c38532505d5f1c240838","source_sha256":"315eab4d8dab69940b20f818f476416be8b990eb18233a0e761b3126a53da626","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_501fd17bf51db5d87b4098e1"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"1bbf8eddf197e09f0265690f6eda98e130388cb42426a1c9bcc1e5e2c11646ac","st":[3,960,3],"unstructured":"yes","semantic_type_hint":"collection"} */ /// Connected bridge endpoints.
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
"group#a1f511dd7b9fe498589012699b97ef178f6589a8305cb1cd0b5a06d611b2ae23":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_11598","chunk_sha256":"27947e07bcff4730e7c34077e2898b4e23e57a567e09a203e97534daa19366ba","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":900,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"a1f511dd7b9fe498589012699b97ef178f6589a8305cb1cd0b5a06d611b2ae23","st":[54,1000,3],"unstructured":"yes","targets":["method_result:GetIdentity#/methods/GetIdentity/returns/$defs/BridgeIdentity/properties/wireguard_pubkey","method_result:GetState#/methods/GetState/returns/$defs/BridgeIdentity/properties/wireguard_pubkey","state#/fields/bridge_identity/field_type/object/wireguard_pubkey"]},
"group#2dbce1aae0dc93486d1349e62b324288a796c7e6d7eae0bcb0d62af097281c34":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"identity_access","ip":[10,990],"pii":[360,650]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2dbce1aae0dc93486d1349e62b324288a796c7e6d7eae0bcb0d62af097281c34","st":[66,820,3],"unstructured":"yes","targets":["method_result:GetIdentity#/methods/GetIdentity/returns/$defs/BridgeIdentity/properties/tls_subject","method_result:GetState#/methods/GetState/returns/$defs/BridgeIdentity/properties/tls_subject","state#/fields/bridge_identity/field_type/object/tls_subject"]},
"group#8fa01d2c901ae8dbc3b728837754de0a273ebbc27ab99ede6df48ac174229c35":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"identity_access","ip":[10,990],"pii":[210,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"8fa01d2c901ae8dbc3b728837754de0a273ebbc27ab99ede6df48ac174229c35","st":[3,680,3],"unstructured":"yes","targets":["method_result:GetIdentity#/methods/GetIdentity/returns/$defs/BridgeIdentity/properties/tls_sans","method_result:GetState#/methods/GetState/returns/$defs/BridgeIdentity/properties/tls_sans","state#/fields/bridge_identity/field_type/object/tls_sans"]},
"group#840efb4b9aa78c38facdf7617cced660832b695b84259b717a88118c6ac0bbe9":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_b31837cfa6a88670867edd5f_structured-v2_1641","chunk_sha256":"d0ab912dbdb0246596f64f073b117027627304d7693540e2a34c3052e79fddd0","source_sha256":"2669049c8022811243fab135cc9e807212655386d040219b6d24c501d1573da9","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_b31837cfa6a88670867edd5f"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":910,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"840efb4b9aa78c38facdf7617cced660832b695b84259b717a88118c6ac0bbe9","st":[68,1000,3],"unstructured":"yes","targets":["method_result:GetIdentity#/methods/GetIdentity/returns/$defs/BridgeIdentity/properties/tls_expires","method_result:GetState#/methods/GetState/returns/$defs/BridgeIdentity/properties/tls_expires","state#/fields/bridge_identity/field_type/object/tls_expires"]},
"group#0d5113f14146f5c63c332bc1fcee62cb67258cdf5b123356ff0ee81ac12b4af8":{"direct_pii":"no","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"identity_access","decisions":{"direct_pii":[980,2420],"linkable_pii":[980,2420],"secret":[970,2370]},"ip":[0,1000],"pii":[30,980]},"rubric":"field-context-v5-semantic-choice","secret":"no","semantic_role":"unresolved","source_fingerprint":"0d5113f14146f5c63c332bc1fcee62cb67258cdf5b123356ff0ee81ac12b4af8","st":[1,1000,3],"unstructured":"no","targets":["method_result:GetIdentity#/methods/GetIdentity/returns/$defs/BridgeIdentity/properties/tls_self_signed","method_result:GetState#/methods/GetState/returns/$defs/BridgeIdentity/properties/tls_self_signed","state#/fields/bridge_identity/field_type/object/tls_self_signed"]},
"group#b41df9dbed06e5311ea55eb82fcc4b798c6eb37f0b55361848a000d6f0d5c66b":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_fe7910351279eba25ff49be3_structured-v2_734","chunk_sha256":"3b18a6c0e18d1155a42a623ccf30288db886e89280246ec812114a7243e44d91","source_sha256":"1399db7af250941149d22c3d7070d7e5cc0d52c49a6d71ca17e2ea2f8539b3c3","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_fe7910351279eba25ff49be3"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"b41df9dbed06e5311ea55eb82fcc4b798c6eb37f0b55361848a000d6f0d5c66b","st":[50,1000,3],"unstructured":"no","targets":["method_result:GetGhostrunner#/methods/GetGhostrunner/returns/$defs/GhostrunnerSurface/properties/port","method_result:GetState#/methods/GetState/returns/$defs/GhostrunnerSurface/properties/port","state#/fields/ghostrunner/field_type/object/port"]},
"group#79d4b7a02c87b8494ea6256fb2ea3a8dc0a0935491842ab53805da9c6af9191c":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_4282","chunk_sha256":"d971c7461b9f38a2706655d61c513d82274c760775b49a749aefe2ed40df652c","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"79d4b7a02c87b8494ea6256fb2ea3a8dc0a0935491842ab53805da9c6af9191c","st":[31,510,3],"unstructured":"yes","targets":["method_result:GetGhostrunner#/methods/GetGhostrunner/returns/$defs/GhostrunnerSurface/properties/bind_addr","method_result:GetState#/methods/GetState/returns/$defs/GhostrunnerSurface/properties/bind_addr","state#/fields/ghostrunner/field_type/object/bind_addr"]},
"group#92821eb245676513f26228bbe754a76bb0ed4d384648141d599bf950299256c3":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"application_component","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"92821eb245676513f26228bbe754a76bb0ed4d384648141d599bf950299256c3","st":[71,760,3],"unstructured":"yes","targets":["method_result:GetGhostrunner#/methods/GetGhostrunner/returns/$defs/GhostrunnerSurface/properties/path","method_result:GetState#/methods/GetState/returns/$defs/GhostrunnerSurface/properties/path","state#/fields/ghostrunner/field_type/object/path"]},
"group#593c7dbe6348a5c7f459c3797ec0af07ec229e8e3a0305adf535302cb13a2299":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"application_component","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"593c7dbe6348a5c7f459c3797ec0af07ec229e8e3a0305adf535302cb13a2299","st":[1,1000,3],"unstructured":"no","targets":["method_result:GetGhostrunner#/methods/GetGhostrunner/returns/$defs/GhostrunnerSurface/properties/enabled","method_result:GetState#/methods/GetState/returns/$defs/GhostrunnerSurface/properties/enabled","state#/fields/ghostrunner/field_type/object/enabled"]},
"group#8d2882c00aaac97216df10051f8c5902a6af480e8dacb284912a5ad90487052b":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_3794","chunk_sha256":"534bdbcdc7381de052b0046ba7778f6dd4846a74860415ef1e8692e1be69bba0","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":630,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"8d2882c00aaac97216df10051f8c5902a6af480e8dacb284912a5ad90487052b","st":[57,900,3],"unstructured":"yes","targets":["method_result:GetState#/methods/GetState/returns/$defs/BridgeEndpoint/properties/id","method_result:ListEndpoints#/methods/ListEndpoints/returns/$defs/BridgeEndpoint/properties/id","state#/fields/endpoints/field_type/array/object/id"]},
"group#e872d557cb9452ba506991a57a29fe1b7ad6c587882de225919ae6298fbed0c5":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[400,610]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e872d557cb9452ba506991a57a29fe1b7ad6c587882de225919ae6298fbed0c5","st":[31,550,3],"unstructured":"yes","targets":["method_result:GetState#/methods/GetState/returns/$defs/BridgeEndpoint/properties/address","method_result:ListEndpoints#/methods/ListEndpoints/returns/$defs/BridgeEndpoint/properties/address","state#/fields/endpoints/field_type/array/object/address"]},
"group#e308689bf419219aa5c166c2f0d9f32ccfa40c0ce1fc4fde51dce94399689ccb":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_bf9e4a606076a9a6ab379d78_structured-v2_5249","chunk_sha256":"2657c2e74ea85e958c02bced35771d7cf63c6073db329f22b0416c9ed0eb68d7","source_sha256":"a408708dcc11c864ebf98e8df9f64c07e0daf778e33f8bd71b40120da3db6a96","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_bf9e4a606076a9a6ab379d78"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"observed_state","source_fingerprint":"e308689bf419219aa5c166c2f0d9f32ccfa40c0ce1fc4fde51dce94399689ccb","st":[64,960,1],"unstructured":"yes","targets":["method_result:GetState#/methods/GetState/returns/$defs/BridgeEndpoint/properties/status","method_result:ListEndpoints#/methods/ListEndpoints/returns/$defs/BridgeEndpoint/properties/status","state#/fields/endpoints/field_type/array/object/status"]},
"group#042e01febd31a9c92a82037e8e329d240df8854227eb2590f2bd81adacb88d27":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_da610c8e1689cfaee8c9e933_structured-v3_1176","chunk_sha256":"9fdf3be06fffd97ae78bd4b2d72adc0b0fd615ae47bec81c23179c1d881a3a6e","source_sha256":"694a5a3ea7bf1f78af112f5634af33fca9c22f6044c2bc824565876e5126e893","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-172/rev3/json/NIST_SP800-172_rev3_catalog.json","version_id":"ver_da610c8e1689cfaee8c9e933"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":510,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"042e01febd31a9c92a82037e8e329d240df8854227eb2590f2bd81adacb88d27","st":[54,1000,3],"unstructured":"yes","targets":["method_result:GetState#/methods/GetState/returns/$defs/BridgeEndpoint/properties/peer_pubkey","method_result:ListEndpoints#/methods/ListEndpoints/returns/$defs/BridgeEndpoint/properties/peer_pubkey","state#/fields/endpoints/field_type/array/object/peer_pubkey"]},
"group#e3b40317a10e17fe5a3037c6ff61843a95aa2b72be743f4f763ad095d6eafe6d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e3b40317a10e17fe5a3037c6ff61843a95aa2b72be743f4f763ad095d6eafe6d","st":[17,980,3],"unstructured":"no","targets":["method_result:GetState#/methods/GetState/returns/$defs/BridgeEndpoint/properties/uptime_secs","method_result:ListEndpoints#/methods/ListEndpoints/returns/$defs/BridgeEndpoint/properties/uptime_secs","state#/fields/endpoints/field_type/array/object/uptime_secs"]},
"group#dce70c2c9ba3690f42ff44fbe860b1be9c06b4f6debe9ce354c16f79edd6740e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"dce70c2c9ba3690f42ff44fbe860b1be9c06b4f6debe9ce354c16f79edd6740e","st":[64,960,1],"unstructured":"yes","targets":["method_result:GetState#/methods/GetState/returns/$defs/GhostbridgeState/properties/status","state#/fields/status"]},
"group#80ce979b767cc5e8719381951b861c874c8508fb71d106ad1f2294eaf38b56d5":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_11592","chunk_sha256":"f19153629468a1907ca3f19f6c200a4e94f9785ac6945f799a8f995f1d6cc9d1","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"80ce979b767cc5e8719381951b861c874c8508fb71d106ad1f2294eaf38b56d5","st":[65,1000,3],"unstructured":"yes","targets":["method_result:GetState#/methods/GetState/returns/$defs/GhostbridgeState/properties/bridge_identity","state#/fields/bridge_identity"]},
"group#91e02843a6a79611e966ac4ef15bfcc05348f9e861ec083a15aa608b6eead299":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"application_component","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"91e02843a6a79611e966ac4ef15bfcc05348f9e861ec083a15aa608b6eead299","st":[65,1000,3],"unstructured":"yes","targets":["method_result:GetState#/methods/GetState/returns/$defs/GhostbridgeState/properties/ghostrunner","state#/fields/ghostrunner"]},
"group#1bbf8eddf197e09f0265690f6eda98e130388cb42426a1c9bcc1e5e2c11646ac":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_501fd17bf51db5d87b4098e1_structured-v2_4332","chunk_sha256":"95c790e8497f6a5aeb733fbec56623e8d75bc87334a4c38532505d5f1c240838","source_sha256":"315eab4d8dab69940b20f818f476416be8b990eb18233a0e761b3126a53da626","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_501fd17bf51db5d87b4098e1"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"1bbf8eddf197e09f0265690f6eda98e130388cb42426a1c9bcc1e5e2c11646ac","st":[3,960,3],"unstructured":"yes","targets":["method_result:GetState#/methods/GetState/returns/$defs/GhostbridgeState/properties/endpoints","state#/fields/endpoints"]},
"group#0a60392c279fbb6ff025bbc798f1615aca34576114efc244e5f560a4e86a7111":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"identity_access","ip":[10,990],"pii":[160,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0a60392c279fbb6ff025bbc798f1615aca34576114efc244e5f560a4e86a7111","st":[16,280,3],"unstructured":"yes","targets":["state#/fields/bridge_identity/field_type/object/tls_sans/field_type/array"]},
"group#8439ceaa75a7b9f8d3a906e7524bcbca9c7ea1c0e8a81a638fef0cb7ba348906":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"infrastructure","ip":[30,970],"pii":[210,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8439ceaa75a7b9f8d3a906e7524bcbca9c7ea1c0e8a81a638fef0cb7ba348906","st":[3,960,3],"unstructured":"yes","targets":["state#/fields/endpoints/field_type/array"]},
"group#68b4f6251b22de71e43101a9871e2389af375261742395c763e12fbe411d92b2":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"code_schema","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"68b4f6251b22de71e43101a9871e2389af375261742395c763e12fbe411d92b2","st":[65,1000,2],"unstructured":"no","targets":["method_input:GetGhostrunner#/methods/GetGhostrunner/args"]},
"group#626a95b85abba300f340209fae64065b1cd85ebe99b37f9be70f970cc8f84364":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"application_component","ip":[30,970],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"626a95b85abba300f340209fae64065b1cd85ebe99b37f9be70f970cc8f84364","st":[65,1000,2],"unstructured":"yes","targets":["method_result:GetGhostrunner#/methods/GetGhostrunner/returns"]},
"group#749001422b4044a0c151eff779a35ec3ee13ca8e361b8d4e07a61487254fd02e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"application_component","ip":[50,960],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"749001422b4044a0c151eff779a35ec3ee13ca8e361b8d4e07a61487254fd02e","st":[65,1000,3],"unstructured":"yes","targets":["method_result:GetGhostrunner#/methods/GetGhostrunner/returns/$defs/GhostrunnerSurface","method_result:GetState#/methods/GetState/returns/$defs/GhostrunnerSurface"]},
"group#a2d87fd3d8aa1ce0ff7277c955ce885cce9c715efcad4e097c5345869e22e310":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"application_component","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a2d87fd3d8aa1ce0ff7277c955ce885cce9c715efcad4e097c5345869e22e310","st":[65,800,3],"unstructured":"yes","targets":["method_result:GetGhostrunner#/methods/GetGhostrunner/returns/properties/ghostrunner"]},
"group#a731dac5bd5a66bdca65fdd2e49bea1e0d9d132d526c4506c888294d4d6d1ae7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"structural_metadata","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a731dac5bd5a66bdca65fdd2e49bea1e0d9d132d526c4506c888294d4d6d1ae7","st":[65,1000,2],"unstructured":"no","targets":["method_input:GetIdentity#/methods/GetIdentity/args"]},
"group#6614cd0e61301fcf02b7ecf9e25f56614813510ee813859a80d2fa2d4751c9c1":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_5117","chunk_sha256":"119499bb610b8286e86241bbcc244225fd6a01f59571a5837c24274dd8c25186","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"6614cd0e61301fcf02b7ecf9e25f56614813510ee813859a80d2fa2d4751c9c1","st":[65,1000,2],"unstructured":"yes","targets":["method_result:GetIdentity#/methods/GetIdentity/returns"]},
"group#27d53d4ea507f364ce892229da3d0f8dc850ad9260b9ce3ae0ba48b39c3487e0":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_11455","chunk_sha256":"6ce3d4cbc7fc484246b75b1fafd74c844cb64656955866c2144b5010ce2266d7","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"27d53d4ea507f364ce892229da3d0f8dc850ad9260b9ce3ae0ba48b39c3487e0","st":[65,860,3],"unstructured":"yes","targets":["method_result:GetIdentity#/methods/GetIdentity/returns/$defs/BridgeIdentity","method_result:GetState#/methods/GetState/returns/$defs/BridgeIdentity"]},
"group#f63818252c5a7b955e63d09a25522150f785629515c6aa8700f4ae5224f587fa":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"identity_access","ip":[20,990],"pii":[250,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f63818252c5a7b955e63d09a25522150f785629515c6aa8700f4ae5224f587fa","st":[16,350,3],"unstructured":"yes","targets":["method_result:GetIdentity#/methods/GetIdentity/returns/$defs/BridgeIdentity/properties/tls_sans/items","method_result:GetState#/methods/GetState/returns/$defs/BridgeIdentity/properties/tls_sans/items"]},
"group#879f47b8aab45e9806344041dc7f8be379ef3cc0c72b21f0d26d5836f1260370":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"identity_access","ip":[20,990],"pii":[210,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"879f47b8aab45e9806344041dc7f8be379ef3cc0c72b21f0d26d5836f1260370","st":[65,780,3],"unstructured":"yes","targets":["method_result:GetIdentity#/methods/GetIdentity/returns/properties/identity"]},
"group#9ef2df73d5919bca5cd46ae8174363b4da0e8078928b2e4ef065dc1442473d93":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"code_schema","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9ef2df73d5919bca5cd46ae8174363b4da0e8078928b2e4ef065dc1442473d93","st":[65,1000,2],"unstructured":"no","targets":["method_input:GetState#/methods/GetState/args"]},
"group#e2fcd1c8c608d6af195eb7d5b32b68bd2458ab664ef8b1c254c5691e6df111f2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":260,"context":"application_component","ip":[70,930],"pii":[320,690]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e2fcd1c8c608d6af195eb7d5b32b68bd2458ab664ef8b1c254c5691e6df111f2","st":[65,1000,2],"unstructured":"yes","targets":["method_result:GetState#/methods/GetState/returns"]},
"group#88f635e4831879400282ce6b5843532bf518ab4da4ec9419c95528fcad20f7d0":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"code_schema","ip":[30,970],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"88f635e4831879400282ce6b5843532bf518ab4da4ec9419c95528fcad20f7d0","st":[65,960,3],"unstructured":"yes","targets":["method_result:GetState#/methods/GetState/returns/$defs/BridgeEndpoint","method_result:ListEndpoints#/methods/ListEndpoints/returns/$defs/BridgeEndpoint"]},
"group#915280f4243e55f7ae0a7f3ac44fc1f0ddbdb11f115771b5cfa6658865d42d62":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"code_schema","ip":[40,970],"pii":[250,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"915280f4243e55f7ae0a7f3ac44fc1f0ddbdb11f115771b5cfa6658865d42d62","st":[65,990,3],"unstructured":"yes","targets":["method_result:GetState#/methods/GetState/returns/$defs/GhostbridgeState"]},
"group#ccd3bbecf702288bd0be543eabfc53ec861d5c94f134a89ce35f703c8e76d138":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"structural_metadata","ip":[20,980],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ccd3bbecf702288bd0be543eabfc53ec861d5c94f134a89ce35f703c8e76d138","st":[59,1000,2],"unstructured":"yes","targets":["method_result:GetState#/methods/GetState/returns/$defs/GhostbridgeState/properties/endpoints/items"]},
"group#b5cfabacb1ae1d170fa74d6dc2ee2c846775e74beb15c9891eb8ef40b506288b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"application_component","ip":[50,960],"pii":[320,690]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"b5cfabacb1ae1d170fa74d6dc2ee2c846775e74beb15c9891eb8ef40b506288b","st":[65,520,3],"unstructured":"yes","targets":["method_result:GetState#/methods/GetState/returns/properties/state"]},
"group#be5e24d1a73e24a94815355f60532bcaafc8fc3cdc21f8f575fb6458bc0446b7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"be5e24d1a73e24a94815355f60532bcaafc8fc3cdc21f8f575fb6458bc0446b7","st":[65,1000,2],"unstructured":"no","targets":["method_input:ListEndpoints#/methods/ListEndpoints/args"]},
"group#cc96e7ca360da9b06edbc3e8f31b960dce0ac7f060fb9be722353a4d35e408fc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"infrastructure","ip":[30,980],"pii":[140,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cc96e7ca360da9b06edbc3e8f31b960dce0ac7f060fb9be722353a4d35e408fc","st":[65,1000,2],"unstructured":"yes","targets":["method_result:ListEndpoints#/methods/ListEndpoints/returns"]},
"group#305c4cc8fee9d940b630ae704481032c9d3ed41fed225c129a88b8242b4f1c5f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"infrastructure","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"305c4cc8fee9d940b630ae704481032c9d3ed41fed225c129a88b8242b4f1c5f","st":[3,990,3],"unstructured":"yes","targets":["method_result:ListEndpoints#/methods/ListEndpoints/returns/properties/endpoints"]},
"group#aca983f4b81009c0098562fb6349e9f331a875ddad67c922aa3447498a90921e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"structural_metadata","ip":[20,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"aca983f4b81009c0098562fb6349e9f331a875ddad67c922aa3447498a90921e","st":[59,1000,2],"unstructured":"yes","targets":["method_result:ListEndpoints#/methods/ListEndpoints/returns/properties/endpoints/items"]}
}"####,
    }
}
// End source-owned Jev field context.
