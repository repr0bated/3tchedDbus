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
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_11598","chunk_sha256":"27947e07bcff4730e7c34077e2898b4e23e57a567e09a203e97534daa19366ba","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"6d40685303be5a79d9fe68be5187cc5d5e6f8f300ee601930b21829e0b11cff2","unstructured":"yes"} */ /// WireGuard public key identifying this bridge.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "src.network.ghostbridge.identity.wireguard-pubkey@v1"))]
    pub wireguard_pubkey: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5ecdb2b295e6174a3f1350fa98ebb0ed67aeb12c822ffd149f86bd70ec437695","unstructured":"yes"} */ /// TLS certificate subject (CN/SAN).
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "src.service.ghostbridge.identity.tls-subject@v1"))]
    pub tls_subject: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"1a8464db61d482f819477f70371e760da0f4877abe6077229a5b43f7de20ea35","unstructured":"yes"} */ /// TLS certificate DNS SANs.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "src.service.ghostbridge.identity.tls-sans@v1"))]
    pub tls_sans: Vec<String>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_b31837cfa6a88670867edd5f_structured-v2_1641","chunk_sha256":"d0ab912dbdb0246596f64f073b117027627304d7693540e2a34c3052e79fddd0","source_sha256":"2669049c8022811243fab135cc9e807212655386d040219b6d24c501d1573da9","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_b31837cfa6a88670867edd5f"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"d2365dd5061be57c12c111c2ee57055df4510e6b02e914592bce9c2ce355231e","unstructured":"yes"} */ /// TLS certificate expiration timestamp (ISO 8601).
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "src.service.ghostbridge.identity.tls-expires@v1"))]
    pub tls_expires: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"86e3b079a93c102d8fc8638818438c7c31a394433133b408ff54272e863d17f6","unstructured":"no"} */ /// Whether the TLS cert was self-signed or CA-issued.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "sch.service.ghostbridge.identity.tls-self-signed@v1"))]
    pub tls_self_signed: bool,
}

/// Ghostrunner — the browser-based bridge administration UI surface.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.service.ghostbridge.ghostrunner.schema@v1"))]
pub struct GhostrunnerSurface {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_fe7910351279eba25ff49be3_structured-v2_734","chunk_sha256":"3b18a6c0e18d1155a42a623ccf30288db886e89280246ec812114a7243e44d91","source_sha256":"1399db7af250941149d22c3d7070d7e5cc0d52c49a6d71ca17e2ea2f8539b3c3","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_fe7910351279eba25ff49be3"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"7599a316087466a7c0d5637cb608c9791724881ea543cd3533a101654142d664","unstructured":"no"} */ /// TCP port the Ghostrunner web UI listens on.
    #[serde(default)]
    #[schemars(extend(
        "x-oscal-subid" = "mut.service.ghostbridge.ghostrunner.port@v1"
    ))]
    pub port: u16,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_4282","chunk_sha256":"d971c7461b9f38a2706655d61c513d82274c760775b49a749aefe2ed40df652c","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"1e429986b043178599c4a37aa498561473c84215daa5edd959b06389e90aeb85","unstructured":"yes"} */ /// Bind address for the Ghostrunner web UI.
    #[serde(default)]
    #[schemars(extend(
        "x-oscal-subid" = "mut.service.ghostbridge.ghostrunner.bind-addr@v1"
    ))]
    pub bind_addr: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"13e50983b8a2542705784f198fccd8428a886661df9b06f84380e9329685e7e8","unstructured":"yes"} */ /// Base URL path prefix (e.g. "/ghostrunner").
    #[serde(default)]
    #[schemars(extend(
        "x-oscal-subid" = "mut.service.ghostbridge.ghostrunner.path@v1"
    ))]
    pub path: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f9af365cd9bc658cc053653ffd0830435564d0ed2fdd8f953e561666f21b6e7c","unstructured":"no"} */ /// True when the Ghostrunner UI is enabled.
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
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_3794","chunk_sha256":"534bdbcdc7381de052b0046ba7778f6dd4846a74860415ef1e8692e1be69bba0","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"7dbde222a14c608e8d0492a95e714b44bc26fd99866e9b88b78bd72bcc29cd69","unstructured":"yes"} */ /// Unique endpoint identifier.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.network.ghostbridge.endpoint.id@v1"))]
    pub id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d2579d8736ef84abec91d6d3281a43846de443d0f27f43fa0afb73f0b3a471f3","unstructured":"yes"} */ /// Remote address (IP:port).
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.network.ghostbridge.endpoint.address@v1"))]
    pub address: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_bf9e4a606076a9a6ab379d78_structured-v2_5249","chunk_sha256":"2657c2e74ea85e958c02bced35771d7cf63c6073db329f22b0416c9ed0eb68d7","source_sha256":"a408708dcc11c864ebf98e8df9f64c07e0daf778e33f8bd71b40120da3db6a96","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_bf9e4a606076a9a6ab379d78"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"observed_state","source_fingerprint":"23ff07a47a752e80d0b0864e2d0dfa5ec7e36dc900d9e12d427a1d2543921f09","unstructured":"yes"} */ /// Endpoint status: active, connecting, disconnected.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.network.ghostbridge.endpoint.status@v1"))]
    pub status: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_da610c8e1689cfaee8c9e933_structured-v3_1176","chunk_sha256":"9fdf3be06fffd97ae78bd4b2d72adc0b0fd615ae47bec81c23179c1d881a3a6e","source_sha256":"694a5a3ea7bf1f78af112f5634af33fca9c22f6044c2bc824565876e5126e893","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-172/rev3/json/NIST_SP800-172_rev3_catalog.json","version_id":"ver_da610c8e1689cfaee8c9e933"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"c70baf2a584e27d24332fe96f48859cd824943d35466c4ff0ac4810053cd4afe","unstructured":"yes"} */ /// Peer WireGuard public key.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "src.network.ghostbridge.endpoint.peer-pubkey@v1"))]
    pub peer_pubkey: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d44a0b2304fbcd5a37578a498a40fc6e06053c5d3243688f2aa231f74f493740","unstructured":"no"} */ /// Connection uptime in seconds.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.network.ghostbridge.endpoint.uptime@v1"))]
    pub uptime_secs: u64,
}

/// Root state for the Ghostbridge plugin.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.service.ghostbridge.state.schema@v1"))]
#[schemars(extend("x-oscal-category" = "network"))]
pub struct GhostbridgeState {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"fb3602b6b710707a859e3d0f3990cad822b370b88da0d70fba9fa01d5e1287e4","unstructured":"yes"} */ /// Operational status: active, connecting, error.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.service.ghostbridge.status@v1"))]
    pub status: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_11592","chunk_sha256":"f19153629468a1907ca3f19f6c200a4e94f9785ac6945f799a8f995f1d6cc9d1","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"176d2a6cf29108b7ecada4bdbfee8c3ea96fb6a43caea3a46ac1335a1ccb5778","unstructured":"yes"} */ /// Observed bridge identity (aggregates TLS + WireGuard state).
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.service.ghostbridge.identity@v1"))]
    pub bridge_identity: BridgeIdentity,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f8d75be4f204d3f6c148156f6647e61d374477bd4e2f62d947e3dfcbeb00fe5d","unstructured":"yes"} */ /// Ghostrunner web UI surface config.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "exp.service.ghostbridge.ghostrunner@v1"))]
    pub ghostrunner: GhostrunnerSurface,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_501fd17bf51db5d87b4098e1_structured-v2_4332","chunk_sha256":"95c790e8497f6a5aeb733fbec56623e8d75bc87334a4c38532505d5f1c240838","source_sha256":"315eab4d8dab69940b20f818f476416be8b990eb18233a0e761b3126a53da626","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_501fd17bf51db5d87b4098e1"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"4a44483cbf5b3bd946eea16c9273775d0d699b283a085f5f39e436f703893b9b","unstructured":"yes"} */ /// Connected bridge endpoints.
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
"group#6d40685303be5a79d9fe68be5187cc5d5e6f8f300ee601930b21829e0b11cff2":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_11598","chunk_sha256":"27947e07bcff4730e7c34077e2898b4e23e57a567e09a203e97534daa19366ba","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"6d40685303be5a79d9fe68be5187cc5d5e6f8f300ee601930b21829e0b11cff2","unstructured":"yes","targets":["method_result:GetIdentity#/methods/GetIdentity/returns/$defs/BridgeIdentity/properties/wireguard_pubkey","method_result:GetState#/methods/GetState/returns/$defs/BridgeIdentity/properties/wireguard_pubkey","state#/fields/bridge_identity/field_type/object/wireguard_pubkey"]},
"group#5ecdb2b295e6174a3f1350fa98ebb0ed67aeb12c822ffd149f86bd70ec437695":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5ecdb2b295e6174a3f1350fa98ebb0ed67aeb12c822ffd149f86bd70ec437695","unstructured":"yes","targets":["method_result:GetIdentity#/methods/GetIdentity/returns/$defs/BridgeIdentity/properties/tls_subject","method_result:GetState#/methods/GetState/returns/$defs/BridgeIdentity/properties/tls_subject","state#/fields/bridge_identity/field_type/object/tls_subject"]},
"group#1a8464db61d482f819477f70371e760da0f4877abe6077229a5b43f7de20ea35":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"1a8464db61d482f819477f70371e760da0f4877abe6077229a5b43f7de20ea35","unstructured":"yes","targets":["method_result:GetIdentity#/methods/GetIdentity/returns/$defs/BridgeIdentity/properties/tls_sans","method_result:GetState#/methods/GetState/returns/$defs/BridgeIdentity/properties/tls_sans","state#/fields/bridge_identity/field_type/object/tls_sans"]},
"group#d2365dd5061be57c12c111c2ee57055df4510e6b02e914592bce9c2ce355231e":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_b31837cfa6a88670867edd5f_structured-v2_1641","chunk_sha256":"d0ab912dbdb0246596f64f073b117027627304d7693540e2a34c3052e79fddd0","source_sha256":"2669049c8022811243fab135cc9e807212655386d040219b6d24c501d1573da9","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_b31837cfa6a88670867edd5f"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"d2365dd5061be57c12c111c2ee57055df4510e6b02e914592bce9c2ce355231e","unstructured":"yes","targets":["method_result:GetIdentity#/methods/GetIdentity/returns/$defs/BridgeIdentity/properties/tls_expires","method_result:GetState#/methods/GetState/returns/$defs/BridgeIdentity/properties/tls_expires","state#/fields/bridge_identity/field_type/object/tls_expires"]},
"group#86e3b079a93c102d8fc8638818438c7c31a394433133b408ff54272e863d17f6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"86e3b079a93c102d8fc8638818438c7c31a394433133b408ff54272e863d17f6","unstructured":"no","targets":["method_result:GetIdentity#/methods/GetIdentity/returns/$defs/BridgeIdentity/properties/tls_self_signed","method_result:GetState#/methods/GetState/returns/$defs/BridgeIdentity/properties/tls_self_signed","state#/fields/bridge_identity/field_type/object/tls_self_signed"]},
"group#7599a316087466a7c0d5637cb608c9791724881ea543cd3533a101654142d664":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_fe7910351279eba25ff49be3_structured-v2_734","chunk_sha256":"3b18a6c0e18d1155a42a623ccf30288db886e89280246ec812114a7243e44d91","source_sha256":"1399db7af250941149d22c3d7070d7e5cc0d52c49a6d71ca17e2ea2f8539b3c3","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_fe7910351279eba25ff49be3"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"7599a316087466a7c0d5637cb608c9791724881ea543cd3533a101654142d664","unstructured":"no","targets":["method_result:GetGhostrunner#/methods/GetGhostrunner/returns/$defs/GhostrunnerSurface/properties/port","method_result:GetState#/methods/GetState/returns/$defs/GhostrunnerSurface/properties/port","state#/fields/ghostrunner/field_type/object/port"]},
"group#1e429986b043178599c4a37aa498561473c84215daa5edd959b06389e90aeb85":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_4282","chunk_sha256":"d971c7461b9f38a2706655d61c513d82274c760775b49a749aefe2ed40df652c","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"1e429986b043178599c4a37aa498561473c84215daa5edd959b06389e90aeb85","unstructured":"yes","targets":["method_result:GetGhostrunner#/methods/GetGhostrunner/returns/$defs/GhostrunnerSurface/properties/bind_addr","method_result:GetState#/methods/GetState/returns/$defs/GhostrunnerSurface/properties/bind_addr","state#/fields/ghostrunner/field_type/object/bind_addr"]},
"group#13e50983b8a2542705784f198fccd8428a886661df9b06f84380e9329685e7e8":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"13e50983b8a2542705784f198fccd8428a886661df9b06f84380e9329685e7e8","unstructured":"yes","targets":["method_result:GetGhostrunner#/methods/GetGhostrunner/returns/$defs/GhostrunnerSurface/properties/path","method_result:GetState#/methods/GetState/returns/$defs/GhostrunnerSurface/properties/path","state#/fields/ghostrunner/field_type/object/path"]},
"group#f9af365cd9bc658cc053653ffd0830435564d0ed2fdd8f953e561666f21b6e7c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f9af365cd9bc658cc053653ffd0830435564d0ed2fdd8f953e561666f21b6e7c","unstructured":"no","targets":["method_result:GetGhostrunner#/methods/GetGhostrunner/returns/$defs/GhostrunnerSurface/properties/enabled","method_result:GetState#/methods/GetState/returns/$defs/GhostrunnerSurface/properties/enabled","state#/fields/ghostrunner/field_type/object/enabled"]},
"group#7dbde222a14c608e8d0492a95e714b44bc26fd99866e9b88b78bd72bcc29cd69":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_3794","chunk_sha256":"534bdbcdc7381de052b0046ba7778f6dd4846a74860415ef1e8692e1be69bba0","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"7dbde222a14c608e8d0492a95e714b44bc26fd99866e9b88b78bd72bcc29cd69","unstructured":"yes","targets":["method_result:GetState#/methods/GetState/returns/$defs/BridgeEndpoint/properties/id","method_result:ListEndpoints#/methods/ListEndpoints/returns/$defs/BridgeEndpoint/properties/id","state#/fields/endpoints/field_type/array/object/id"]},
"group#d2579d8736ef84abec91d6d3281a43846de443d0f27f43fa0afb73f0b3a471f3":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d2579d8736ef84abec91d6d3281a43846de443d0f27f43fa0afb73f0b3a471f3","unstructured":"yes","targets":["method_result:GetState#/methods/GetState/returns/$defs/BridgeEndpoint/properties/address","method_result:ListEndpoints#/methods/ListEndpoints/returns/$defs/BridgeEndpoint/properties/address","state#/fields/endpoints/field_type/array/object/address"]},
"group#23ff07a47a752e80d0b0864e2d0dfa5ec7e36dc900d9e12d427a1d2543921f09":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_bf9e4a606076a9a6ab379d78_structured-v2_5249","chunk_sha256":"2657c2e74ea85e958c02bced35771d7cf63c6073db329f22b0416c9ed0eb68d7","source_sha256":"a408708dcc11c864ebf98e8df9f64c07e0daf778e33f8bd71b40120da3db6a96","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_bf9e4a606076a9a6ab379d78"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"observed_state","source_fingerprint":"23ff07a47a752e80d0b0864e2d0dfa5ec7e36dc900d9e12d427a1d2543921f09","unstructured":"yes","targets":["method_result:GetState#/methods/GetState/returns/$defs/BridgeEndpoint/properties/status","method_result:ListEndpoints#/methods/ListEndpoints/returns/$defs/BridgeEndpoint/properties/status","state#/fields/endpoints/field_type/array/object/status"]},
"group#c70baf2a584e27d24332fe96f48859cd824943d35466c4ff0ac4810053cd4afe":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_da610c8e1689cfaee8c9e933_structured-v3_1176","chunk_sha256":"9fdf3be06fffd97ae78bd4b2d72adc0b0fd615ae47bec81c23179c1d881a3a6e","source_sha256":"694a5a3ea7bf1f78af112f5634af33fca9c22f6044c2bc824565876e5126e893","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-172/rev3/json/NIST_SP800-172_rev3_catalog.json","version_id":"ver_da610c8e1689cfaee8c9e933"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"c70baf2a584e27d24332fe96f48859cd824943d35466c4ff0ac4810053cd4afe","unstructured":"yes","targets":["method_result:GetState#/methods/GetState/returns/$defs/BridgeEndpoint/properties/peer_pubkey","method_result:ListEndpoints#/methods/ListEndpoints/returns/$defs/BridgeEndpoint/properties/peer_pubkey","state#/fields/endpoints/field_type/array/object/peer_pubkey"]},
"group#d44a0b2304fbcd5a37578a498a40fc6e06053c5d3243688f2aa231f74f493740":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d44a0b2304fbcd5a37578a498a40fc6e06053c5d3243688f2aa231f74f493740","unstructured":"no","targets":["method_result:GetState#/methods/GetState/returns/$defs/BridgeEndpoint/properties/uptime_secs","method_result:ListEndpoints#/methods/ListEndpoints/returns/$defs/BridgeEndpoint/properties/uptime_secs","state#/fields/endpoints/field_type/array/object/uptime_secs"]},
"group#fb3602b6b710707a859e3d0f3990cad822b370b88da0d70fba9fa01d5e1287e4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"fb3602b6b710707a859e3d0f3990cad822b370b88da0d70fba9fa01d5e1287e4","unstructured":"yes","targets":["method_result:GetState#/methods/GetState/returns/$defs/GhostbridgeState/properties/status","state#/fields/status"]},
"group#176d2a6cf29108b7ecada4bdbfee8c3ea96fb6a43caea3a46ac1335a1ccb5778":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_11592","chunk_sha256":"f19153629468a1907ca3f19f6c200a4e94f9785ac6945f799a8f995f1d6cc9d1","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"176d2a6cf29108b7ecada4bdbfee8c3ea96fb6a43caea3a46ac1335a1ccb5778","unstructured":"yes","targets":["method_result:GetState#/methods/GetState/returns/$defs/GhostbridgeState/properties/bridge_identity","state#/fields/bridge_identity"]},
"group#f8d75be4f204d3f6c148156f6647e61d374477bd4e2f62d947e3dfcbeb00fe5d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f8d75be4f204d3f6c148156f6647e61d374477bd4e2f62d947e3dfcbeb00fe5d","unstructured":"yes","targets":["method_result:GetState#/methods/GetState/returns/$defs/GhostbridgeState/properties/ghostrunner","state#/fields/ghostrunner"]},
"group#4a44483cbf5b3bd946eea16c9273775d0d699b283a085f5f39e436f703893b9b":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_501fd17bf51db5d87b4098e1_structured-v2_4332","chunk_sha256":"95c790e8497f6a5aeb733fbec56623e8d75bc87334a4c38532505d5f1c240838","source_sha256":"315eab4d8dab69940b20f818f476416be8b990eb18233a0e761b3126a53da626","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_501fd17bf51db5d87b4098e1"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"4a44483cbf5b3bd946eea16c9273775d0d699b283a085f5f39e436f703893b9b","unstructured":"yes","targets":["method_result:GetState#/methods/GetState/returns/$defs/GhostbridgeState/properties/endpoints","state#/fields/endpoints"]},
"group#b41f1fa3f45c3f9a589ed1293fa9f8df4666ee1e7188ab328a7326c44aca03eb":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b41f1fa3f45c3f9a589ed1293fa9f8df4666ee1e7188ab328a7326c44aca03eb","unstructured":"yes","targets":["state#/fields/bridge_identity/field_type/object/tls_sans/field_type/array"]},
"group#aa9fe2e96a53f3313cbf49a393c142e87980824b576ca21690bcb4debdbfbc14":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"aa9fe2e96a53f3313cbf49a393c142e87980824b576ca21690bcb4debdbfbc14","unstructured":"yes","targets":["state#/fields/endpoints/field_type/array"]},
"group#f933ab64e24c7fe8cc14b0ea13f9c6b6c17fd31d0a61541893d99d994a4837ea":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f933ab64e24c7fe8cc14b0ea13f9c6b6c17fd31d0a61541893d99d994a4837ea","unstructured":"no","targets":["method_input:GetGhostrunner#/methods/GetGhostrunner/args"]},
"group#4ec34e2eec752034805aaabbd472d23172ed4705f14b37d8805629738face436":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4ec34e2eec752034805aaabbd472d23172ed4705f14b37d8805629738face436","unstructured":"yes","targets":["method_result:GetGhostrunner#/methods/GetGhostrunner/returns"]},
"group#e839d18766a66271f032459704abedcb98eaf37749c90febf2a67ec76b692fbe":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e839d18766a66271f032459704abedcb98eaf37749c90febf2a67ec76b692fbe","unstructured":"yes","targets":["method_result:GetGhostrunner#/methods/GetGhostrunner/returns/$defs/GhostrunnerSurface","method_result:GetState#/methods/GetState/returns/$defs/GhostrunnerSurface"]},
"group#3949c35ddb4e50eab0ae905210df90cce8fed57f73158bc67ffa7c1330a09e17":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3949c35ddb4e50eab0ae905210df90cce8fed57f73158bc67ffa7c1330a09e17","unstructured":"yes","targets":["method_result:GetGhostrunner#/methods/GetGhostrunner/returns/properties/ghostrunner"]},
"group#2b7b664844248ca958b0c4bb13f3666d037595758e0d8470a7a00346de2a3fa7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2b7b664844248ca958b0c4bb13f3666d037595758e0d8470a7a00346de2a3fa7","unstructured":"no","targets":["method_input:GetIdentity#/methods/GetIdentity/args"]},
"group#9c2d0625408433bec19acf06e03b35532260ef880866776da923ae3bb9c15083":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_5117","chunk_sha256":"119499bb610b8286e86241bbcc244225fd6a01f59571a5837c24274dd8c25186","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"9c2d0625408433bec19acf06e03b35532260ef880866776da923ae3bb9c15083","unstructured":"yes","targets":["method_result:GetIdentity#/methods/GetIdentity/returns"]},
"group#26f2b10d6447e5622592f748bcaf797fe12136448414c1f27f588026e05e4f50":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_11455","chunk_sha256":"6ce3d4cbc7fc484246b75b1fafd74c844cb64656955866c2144b5010ce2266d7","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"26f2b10d6447e5622592f748bcaf797fe12136448414c1f27f588026e05e4f50","unstructured":"yes","targets":["method_result:GetIdentity#/methods/GetIdentity/returns/$defs/BridgeIdentity","method_result:GetState#/methods/GetState/returns/$defs/BridgeIdentity"]},
"group#ca50c1418f4d821e216656751f8a92efcad8122918e27d32e5c0fb6f6386c212":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ca50c1418f4d821e216656751f8a92efcad8122918e27d32e5c0fb6f6386c212","unstructured":"yes","targets":["method_result:GetIdentity#/methods/GetIdentity/returns/$defs/BridgeIdentity/properties/tls_sans/items","method_result:GetState#/methods/GetState/returns/$defs/BridgeIdentity/properties/tls_sans/items"]},
"group#7be0cbdf7eb344a450d61c17dbc0e7851e514ea2039ac2a223a583350999d9a0":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7be0cbdf7eb344a450d61c17dbc0e7851e514ea2039ac2a223a583350999d9a0","unstructured":"yes","targets":["method_result:GetIdentity#/methods/GetIdentity/returns/properties/identity"]},
"group#c1d2cc2f6ae31eccc8c8c08dbb5ee2e13851f3dd184ed868c55e4623b1f64000":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c1d2cc2f6ae31eccc8c8c08dbb5ee2e13851f3dd184ed868c55e4623b1f64000","unstructured":"no","targets":["method_input:GetState#/methods/GetState/args"]},
"group#318fd67e81abe948be1ee56cea60385f873bd08a60adbb27b261dde0cca445ef":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"318fd67e81abe948be1ee56cea60385f873bd08a60adbb27b261dde0cca445ef","unstructured":"yes","targets":["method_result:GetState#/methods/GetState/returns"]},
"group#80ca241f27e59d5cd1dce2246d1cf8240dc88a2c8ffde896faaf6bf9be7a5873":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"80ca241f27e59d5cd1dce2246d1cf8240dc88a2c8ffde896faaf6bf9be7a5873","unstructured":"yes","targets":["method_result:GetState#/methods/GetState/returns/$defs/BridgeEndpoint","method_result:ListEndpoints#/methods/ListEndpoints/returns/$defs/BridgeEndpoint"]},
"group#2d6cf40d6eb46c930e84834551cac953dcc3b5bcf337f6deab47a3ed378f5268":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2d6cf40d6eb46c930e84834551cac953dcc3b5bcf337f6deab47a3ed378f5268","unstructured":"yes","targets":["method_result:GetState#/methods/GetState/returns/$defs/GhostbridgeState"]},
"group#3d5bf83e9ec7e1ac941a256bddc09a69849f34f3da581cfd8a874527d2534c48":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3d5bf83e9ec7e1ac941a256bddc09a69849f34f3da581cfd8a874527d2534c48","unstructured":"yes","targets":["method_result:GetState#/methods/GetState/returns/$defs/GhostbridgeState/properties/endpoints/items"]},
"group#15b0b963968879bef93f148bfcd5d7d7a5983ea1115ac992318fe6556320219f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"15b0b963968879bef93f148bfcd5d7d7a5983ea1115ac992318fe6556320219f","unstructured":"yes","targets":["method_result:GetState#/methods/GetState/returns/properties/state"]},
"group#bbfdaa5058519d700d2765544c723c5c9a4bd5a1b621468a110a44ce58803326":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bbfdaa5058519d700d2765544c723c5c9a4bd5a1b621468a110a44ce58803326","unstructured":"no","targets":["method_input:ListEndpoints#/methods/ListEndpoints/args"]},
"group#c9613da99eac3c52a0ea7a29d302103e2ed984b273984e7570c569a1b0bf859a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c9613da99eac3c52a0ea7a29d302103e2ed984b273984e7570c569a1b0bf859a","unstructured":"yes","targets":["method_result:ListEndpoints#/methods/ListEndpoints/returns"]},
"group#712aeada505affe8caade131b5b421697ee49f2cbff67a9731c9e9e04757097c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"712aeada505affe8caade131b5b421697ee49f2cbff67a9731c9e9e04757097c","unstructured":"yes","targets":["method_result:ListEndpoints#/methods/ListEndpoints/returns/properties/endpoints"]},
"group#a276e32fb4a798869c1ed1081902096f1bf17d06f75592415e350c77b589fe3e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a276e32fb4a798869c1ed1081902096f1bf17d06f75592415e350c77b589fe3e","unstructured":"yes","targets":["method_result:ListEndpoints#/methods/ListEndpoints/returns/properties/endpoints/items"]}
}"####,
    }
}
// End source-owned Jev field context.
