//! Web UI Plugin - serves embedded React SPA
//!
//! Follows the 3-section plugin pattern:
//! - SECTION 1: Immutable Identity (set once, never changes)
//! - SECTION 2: Tunable Config (can change, snowball tracks all changes)
//! - SECTION 3: Capabilities (what this plugin can do)
//!
//! Uses op-identity crate for WireGuard-based authentication.

use anyhow::Result;
use async_trait::async_trait;
use op_snowball::PluginFootprint;
use op_state::{ApplyResult, Checkpoint, PluginCapabilities, StateDiff, StatePlugin};
use op_state_store::PluginSchema;
#[cfg(test)]
use op_state_store::{Constraint, FieldSchema, FieldType};
use serde::{Deserialize, Serialize};
#[cfg(test)]
use simd_json::json;
use simd_json::{OwnedValue as Value, prelude::*};
use std::collections::HashMap;

// ============================================================================
// SECTION 1: IMMUTABLE IDENTITY (set once, never changes)
// ============================================================================

/// Plugin identity - immutable after creation.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.software.plugin.web-ui.identity.schema@v1"))]
pub struct WebUiIdentity {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"application_component","ip":[40,960],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"2703f2b434f33371c53bb69110f3cda125851719a525dfa55d5f7bf2ba3d0777","st":[57,830,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Plugin name (immutable).
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.web-ui.identity.name@v1"))]
    pub name: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_ef5e4305ff3561fbd47075af_structured-v3_0","chunk_sha256":"bcd48b154e3524f712312f9d8b37c620171d6a9aae5fd6e9727edd1a42cc98ca","source_sha256":"ad76d5f8c1e8b82d9ecf14eecb124d6ce671a2df6e3ac7d80dbd3cd7c58cc2e0","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-to-policy/3b29242c6313395278dc521426e5ed301a3a12c8/go/docs/ocm/oscal/component-definition.json","version_id":"ver_ef5e4305ff3561fbd47075af"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":600,"context":"application_component"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"5d5fadbb4339b6fbeb3a8dd4accfeb5388304c0eb9e04556bc80dcca0bd9e4ef","st":[76,960,1],"unstructured":"yes","semantic_type_hint":"version"} */ /// Semantic version.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.web-ui.identity.version@v1"))]
    pub version: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"application_component","ip":[20,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5c6d2e7a9195b34c75a1c84bd51d6296ba5a8b421311492095bd0e0ceeb5aab8","st":[19,790,3],"unstructured":"yes","semantic_type_hint":"enum_discriminator"} */ /// Plugin classification.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.web-ui.identity.plugin-type@v1"))]
    pub plugin_type: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"application_component","ip":[40,960],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"c81094d64ed54eedaf4ff1477e1a7562f02e2e0a208d2a232ec7a9620a4c0956","st":[57,320,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Asset serving driver.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.web-ui.identity.driver@v1"))]
    pub driver: String,
}

impl Default for WebUiIdentity {
    fn default() -> Self {
        Self {
            name: "web_ui".to_string(),
            version: "3.0.0".to_string(),
            plugin_type: "ui".to_string(),
            driver: "rust-embed".to_string(),
        }
    }
}

// ============================================================================
// SECTION 2: TUNABLE CONFIG (can change, snowball tracks all changes)
// ============================================================================

/// Tunable configuration - changes tracked in snowball.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.software.plugin.web-ui.tunables.schema@v1"))]
pub struct WebUiTunables {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"application_component","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"8cab0e0b4d391fc1fd60c16e72a9324a9b638ad3c40bc49e29d50ae774737438","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// Whether UI serving is enabled.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.web-ui.tunables.enabled@v1"))]
    pub enabled: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"application_component","ip":[20,980],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"cb5d98705d0b8ae862eec3cd71f5701b0f16e3d31bce00b4f4c286466b5d4d16","st":[3,940,3],"unstructured":"yes","semantic_type_hint":"collection"} */ /// CORS allowed origins.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.web-ui.tunables.cors-origins@v1"))]
    pub cors_origins: Vec<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"application_component","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f9bb3247a70895e24c4898a8f17f75bf2d9794a827ad50d527b435389198f6bf","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// Enable gzip/brotli compression.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.web-ui.tunables.compression@v1"))]
    pub compression: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"b106b41ba37853e1cf3e5e2df2505571c7d1a5ca2c77f6c40483c8247dec43a2","st":[17,990,3],"unstructured":"no","semantic_type_hint":"duration"} */ /// Cache TTL for static assets (seconds).
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.web-ui.tunables.cache-ttl@v1"))]
    pub cache_ttl: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"application_component","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"9bb6b85c31e9ed2519c092af5c2811d7381c8bc55d829cd9bad13a6b28a22bf8","st":[66,770,3],"unstructured":"yes","semantic_type_hint":"text"} */ /// UI theme preference.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.web-ui.tunables.theme@v1"))]
    pub theme: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"application_component","ip":[50,950],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"0bd182845489c06f3accc1e8092d662c194532cec6dd4d461ca56a904a2a6719","st":[35,1000,3],"unstructured":"yes","semantic_type_hint":"map"} */ /// Feature flags for progressive rollout.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.web-ui.tunables.feature-flags@v1"))]
    pub feature_flags: HashMap<String, bool>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"application_component","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"84be39f2b01a5fdebc62b68f2bff4215c0b6c84277dc962829a143f060cd6192","st":[65,1000,3],"unstructured":"unresolved","semantic_type_hint":"structured_record"} */ /// WebSocket configuration.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.web-ui.tunables.websocket@v1"))]
    pub websocket: WebSocketConfig,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"application_component","ip":[20,980],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f0720748f0cc278ae8d33f78b8e075a67fca9eecc30ef8472b77b5244f96c60f","st":[65,1000,3],"unstructured":"unresolved","semantic_type_hint":"structured_record"} */ /// API configuration.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.web-ui.tunables.api@v1"))]
    pub api: ApiConfig,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"application_component","ip":[30,970],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"874bfc4a3d579df282d009c9c9952f8aed15424702a93a8e5c08ac22ec62ed42","st":[65,1000,3],"unstructured":"yes","semantic_type_hint":"structured_record"} */ /// Security configuration.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.web-ui.tunables.security@v1"))]
    pub security: SecurityConfig,
}

impl Default for WebUiTunables {
    fn default() -> Self {
        Self {
            enabled: true,
            cors_origins: vec!["*".to_string()],
            compression: true,
            cache_ttl: 86400,
            theme: "dark".to_string(),
            feature_flags: HashMap::new(),
            websocket: WebSocketConfig::default(),
            api: ApiConfig::default(),
            security: SecurityConfig::default(),
        }
    }
}

/// WebSocket runtime configuration.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.software.plugin.web-ui.websocket.schema@v1"))]
pub struct WebSocketConfig {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"application_component","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"6de0dcf54bc13039c061b388dad3d747dac626c541f794e95d139cabb4356afd","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// Whether WebSocket is enabled.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.web-ui.websocket.enabled@v1"))]
    pub enabled: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"application_component","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"5eb55c4bbf3a7bc37113175625757874630a58178c01cb49c60db91515cc87f7","st":[8,980,3],"unstructured":"no","semantic_type_hint":"count"} */ /// Maximum concurrent WebSocket connections.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.web-ui.websocket.max-connections@v1"))]
    pub max_connections: u32,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"application_component","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"89127958d7116cb41243d616e86726d1ae6672fc5fce6143544a3a94a75a84ac","st":[17,990,3],"unstructured":"no","semantic_type_hint":"duration"} */ /// Ping interval in milliseconds.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.web-ui.websocket.ping-interval-ms@v1"))]
    pub ping_interval_ms: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"application_component","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"083e9ef2af8ba603c7102f808508810fa25f1311383ee539640e5e637c070b9f","st":[62,990,3],"unstructured":"no","semantic_type_hint":"size"} */ /// Maximum inbound message size in bytes.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.web-ui.websocket.message-size-limit@v1"))]
    pub message_size_limit: usize,
}

impl Default for WebSocketConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_connections: 1000,
            ping_interval_ms: 30000,
            message_size_limit: 1024 * 1024,
        }
    }
}

/// API runtime configuration.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.software.plugin.web-ui.api.schema@v1"))]
pub struct ApiConfig {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"2f6f83b9d2e108c79b3584314b11449efa78e94f2fd5db9281afa5332c0c4716","st":[36,570,3],"unstructured":"no","semantic_type_hint":"unknown"} */ /// Rate limit in requests per second.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.web-ui.api.rate-limit-rps@v1"))]
    pub rate_limit_rps: u32,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"application_component","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e40b51a27386022e0551305895c84384ca0b9c3bbc87da7bc379481000d2c798","st":[17,980,3],"unstructured":"no","semantic_type_hint":"duration"} */ /// Request timeout in milliseconds.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.web-ui.api.timeout-ms@v1"))]
    pub timeout_ms: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"application_component","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"019d2bae5bb85112893922b28ea7115cf33bb4d95999a7d2bd91063a32446f5a","st":[62,970,3],"unstructured":"unresolved","semantic_type_hint":"size"} */ /// Maximum request payload size in bytes.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.web-ui.api.max-payload-bytes@v1"))]
    pub max_payload_bytes: usize,
}

impl Default for ApiConfig {
    fn default() -> Self {
        Self {
            rate_limit_rps: 100,
            timeout_ms: 30000,
            max_payload_bytes: 10 * 1024 * 1024,
        }
    }
}

/// Security runtime configuration.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.software.plugin.web-ui.security.schema@v1"))]
pub struct SecurityConfig {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_8353","chunk_sha256":"f6a45d4acde9ee40a5d5904054926333740ffa1bf7d681cb47d28e447aecc9c9","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":840,"context":"identity_access","decisions":{"linkable_pii":[960,2380]},"pii":[50,960]},"rubric":"field-context-v5-semantic-choice","secret":"no","semantic_role":"unresolved","source_fingerprint":"27de30f1aa5ed1558baebe34868648d3f159845e4c1ce964a809838e2c865aad","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// Whether authentication is required.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.web-ui.security.require-auth@v1"))]
    pub require_auth: bool,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"identity_access","decisions":{"direct_pii":[980,2280],"linkable_pii":[980,2280],"secret":[890,2230]},"ip":[10,990],"pii":[80,930]},"rubric":"field-context-v5-semantic-choice","secret":"no","semantic_role":"unresolved","source_fingerprint":"a7dfcb9890b0d29d7990b676f12e5ed2a77f8ced176b310934023c0662535971","st":[17,990,3],"unstructured":"no","semantic_type_hint":"duration"} */ /// Session TTL in seconds.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.web-ui.security.session-ttl-seconds@v1"))]
    pub session_ttl_seconds: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"1f5d93e7b9e9e338c1e8298ae348b642cdc2aa76b9181e84f8fc696b76910552","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// Whether CSRF protection is enabled.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.web-ui.security.csrf-enabled@v1"))]
    pub csrf_enabled: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"application_component","ip":[60,940],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"24dc85f93508de313d4be4cea6d53e9770bc912846e6d50a5d376962a5753adf","st":[66,950,3],"unstructured":"yes","semantic_type_hint":"text"} */ /// Content-Security-Policy string.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.web-ui.security.csp-policy@v1"))]
    pub csp_policy: String,
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            require_auth: true,
            session_ttl_seconds: 3600,
            csrf_enabled: true,
            csp_policy: "default-src 'self'".to_string(),
        }
    }
}

// ============================================================================
// SECTION 3: CAPABILITIES (what this plugin can do)
// ============================================================================

/// Plugin capabilities - read-only.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.software.plugin.web-ui.capabilities.schema@v1"))]
pub struct WebUiCapabilities {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ca7eb18198d29f216517b8f61b3c4766e4857fb8e30937e576af6749111a4bda","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// Whether the plugin can serve static assets.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.web-ui.capabilities.can-serve-static@v1"))]
    pub can_serve_static: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"application_component","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"696614b602cf086eb08a43778562024cfd34dc923f367a7797ab0d30ed8d1b39","st":[1,990,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// Whether the plugin can proxy API requests.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.web-ui.capabilities.can-proxy-api@v1"))]
    pub can_proxy_api: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"607884153d4b89bf58f5a6803f0beaed974436500d40f4f9eb8ca81a06c287ee","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// Whether the plugin supports WebSocket.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.web-ui.capabilities.can-websocket@v1"))]
    pub can_websocket: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"application_component","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0559dec5951bda00c8f5959cb21c3244af1ca50081357bc902da543cab6a88ad","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// Whether the plugin supports Server-Sent Events.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.web-ui.capabilities.can-sse@v1"))]
    pub can_sse: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"3e130fb49f2639539037a9c4b9691099a7b57601a975a9a811dd60641ab292d9","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// Whether hot reload is supported (false for embedded UI).
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.web-ui.capabilities.supports-hot-reload@v1"))]
    pub supports_hot_reload: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"6075d7c0c465f3f1115156621b21778e373883173bf7d071d7e36941ca38ee91","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// Whether compression is supported.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.web-ui.capabilities.supports-compression@v1"))]
    pub supports_compression: bool,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_3061","chunk_sha256":"ca013824a69dab966a432e56efb73c9cbbcdc3c7faf5315f3f15aaf1d3e3b252","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":580,"context":"application_component"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"8c965efa2b592ff04f8d8f1a1e515c5c30b12016b5ca8dd17895081cab3adde2","st":[1,990,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// Whether the plugin requires root privileges.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.web-ui.capabilities.requires-root@v1"))]
    pub requires_root: bool,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_11644","chunk_sha256":"d14084204defbf7726de2ae65c235589cc5dc1262aef3a235b1e1dbe9878c6ea","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":730,"context":"application_component"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"3773e9ccba70e5fba88627e59f1bbf7b17d4028a33fefacd58d9260cb62a1658","st":[3,1000,3],"unstructured":"yes","semantic_type_hint":"collection"} */ /// Supported platforms.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.web-ui.capabilities.supported-platforms@v1"))]
    pub supported_platforms: Vec<String>,
}

impl Default for WebUiCapabilities {
    fn default() -> Self {
        Self {
            can_serve_static: true,
            can_proxy_api: true,
            can_websocket: true,
            can_sse: true,
            supports_hot_reload: false,
            supports_compression: true,
            requires_root: false,
            supported_platforms: vec!["linux".to_string(), "macos".to_string()],
        }
    }
}

/// Top-level Web UI state exposed by the plugin.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.software.plugin.web-ui.schema@v1"))]
#[schemars(extend("x-oscal-category" = "ui"))]
pub struct WebUiState {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_a4bf287e6c75ef47a792e631_structured-v2_2062","chunk_sha256":"7637b0443f22057266dcaa5f7a559358649128ec97af884a4d0257003e929968","source_sha256":"9324021d5d88aeb4ba8f52dd225321bbc64ccc52af0270f9c1b26f1be18ed8ea","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_a4bf287e6c75ef47a792e631"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"identity_access","pii":[1440,420]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"0d501424cae4a3d878a3e06941e813b4c3ade8517a34402cbe4ef862b12b9b51","st":[65,1000,3],"unstructured":"yes","semantic_type_hint":"structured_record"} */ /// Immutable identity.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "sch.software.plugin.web-ui.identity@v1"))]
    pub identity: WebUiIdentity,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_501fd17bf51db5d87b4098e1_structured-v2_1437","chunk_sha256":"a234b1f065e939900ac08ffca8ae847d88d630ce32d7e0a5477145092b275fa7","source_sha256":"315eab4d8dab69940b20f818f476416be8b990eb18233a0e761b3126a53da626","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_501fd17bf51db5d87b4098e1"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":840,"context":"application_component"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"b6cd98b9ecd127f10021f0670749b46778f9c2fbca10d6433afe879dd56436a1","st":[65,570,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Tunable configuration.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.web-ui.tunables@v1"))]
    pub tunables: WebUiTunables,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"application_component","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8cda4e3b412f1d28aec2e4afb56efcf5840f6e2bfcb9e6c944c5e94ada2fce0c","st":[35,570,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Read-only capabilities.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.web-ui.capabilities@v1"))]
    pub capabilities: WebUiCapabilities,
}

impl WebUiTunables {
    /// Property schema - tracks which tunable fields exist (append-only).
    pub fn property_schema() -> Vec<String> {
        vec![
            "enabled".to_string(),
            "cors_origins".to_string(),
            "compression".to_string(),
            "cache_ttl".to_string(),
            "theme".to_string(),
            "feature_flags".to_string(),
            "websocket".to_string(),
            "api".to_string(),
            "security".to_string(),
        ]
    }
}

// ============================================================================
// PLUGIN IMPLEMENTATION
// ============================================================================

/// Web UI State Plugin
pub struct WebUiPlugin {
    identity: WebUiIdentity,
    tunables: WebUiTunables,
    capabilities: WebUiCapabilities,
    #[allow(dead_code)]
    snowball_sender: Option<tokio::sync::mpsc::UnboundedSender<PluginFootprint>>,
}

impl WebUiPlugin {
    pub fn new() -> Self {
        Self {
            identity: WebUiIdentity::default(),
            tunables: WebUiTunables::default(),
            capabilities: WebUiCapabilities::default(),
            snowball_sender: None,
        }
    }

    pub fn with_snowball_sender(
        snowball_sender: tokio::sync::mpsc::UnboundedSender<PluginFootprint>,
    ) -> Self {
        Self {
            identity: WebUiIdentity::default(),
            tunables: WebUiTunables::default(),
            capabilities: WebUiCapabilities::default(),
            snowball_sender: Some(snowball_sender),
        }
    }

    /// Get identity.
    pub fn identity(&self) -> &WebUiIdentity {
        &self.identity
    }

    /// Get tunables.
    pub fn tunables(&self) -> &WebUiTunables {
        &self.tunables
    }

    /// Get capabilities.
    pub fn capabilities(&self) -> &WebUiCapabilities {
        &self.capabilities
    }

    /// Check if a path is immutable.
    pub fn is_path_immutable(path: &str) -> bool {
        let immutable_paths = [
            "/identity",
            "/identity/name",
            "/identity/plugin_type",
            "/identity/driver",
        ];
        immutable_paths.iter().any(|p| path.starts_with(p))
    }

    /// Validate tunables against schema.
    pub fn validate_tunables(tunables: &Value) -> Result<()> {
        if !tunables.is_object() {
            anyhow::bail!("Tunables must be an object");
        }

        if tunables.get("enabled").is_none() {
            anyhow::bail!("Missing required field: enabled");
        }

        // Validate theme enum.
        if let Some(theme) = tunables.get("theme") {
            if let Some(theme_str) = theme.as_str() {
                if !["dark", "light", "system"].contains(&theme_str) {
                    anyhow::bail!("Invalid theme: must be dark, light, or system");
                }
            }
        }

        Ok(())
    }

    pub(crate) fn current_state() -> WebUiState {
        WebUiState {
            identity: WebUiIdentity::default(),
            tunables: WebUiTunables::default(),
            capabilities: WebUiCapabilities::default(),
        }
    }
}

impl Default for WebUiPlugin {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl StatePlugin for WebUiPlugin {
    fn name(&self) -> &str {
        &self.identity.name
    }

    fn version(&self) -> &str {
        &self.identity.version
    }

    fn schema(&self) -> Option<op_state_store::PluginSchema> {
        let mut schema = web_ui_schema();
        super::common::oscal::ensure_category_metadata_fields(&mut schema);
        Some(schema.subsidiary(|capability| matches!(capability, "gemma.invoke" | "gemma.read")))
    }

    fn is_available(&self) -> bool {
        true // UI is always available (embedded).
    }

    fn unavailable_reason(&self) -> String {
        String::new() // Never unavailable.
    }

    async fn calculate_diff(&self, current: &Value, desired: &Value) -> Result<StateDiff> {
        let _ = (current, desired);
        anyhow::bail!(
            "generic web_ui state diff is unsupported; use its canonical principal/session-owned workspace methods"
        )
    }

    async fn apply_state(&self, diff: &StateDiff) -> Result<ApplyResult> {
        let _ = diff;
        anyhow::bail!(
            "generic web_ui state apply is unsupported; use its canonical principal/session-owned workspace methods"
        )
    }

    async fn verify_state(&self, desired: &Value) -> Result<bool> {
        let _ = desired;
        anyhow::bail!(
            "generic web_ui verification is unsupported; use a canonical workspace read receipt"
        )
    }

    async fn create_checkpoint(&self) -> Result<Checkpoint> {
        anyhow::bail!(
            "generic web_ui checkpoints are unsupported; workspace revisions are owned by the canonical durable document methods"
        )
    }

    async fn rollback(&self, checkpoint: &Checkpoint) -> Result<()> {
        let _ = checkpoint;
        anyhow::bail!(
            "generic web_ui rollback is unsupported; no canonical rollback method is declared"
        )
    }

    fn capabilities(&self) -> PluginCapabilities {
        PluginCapabilities {
            supports_rollback: false,
            supports_checkpoints: false,
            supports_verification: false,
            atomic_operations: false,
        }
    }
}

/// Derived `web_ui` schema from the typed [`WebUiState`] struct via schemars.
pub(crate) fn web_ui_schema() -> PluginSchema {
    let root = serde_json::to_value(schemars::schema_for!(WebUiState))
        .expect("schemars schema serializes to JSON");
    let mut schema = super::schemars_adapter::plugin_schema_from_json(
        "web_ui",
        "3.0.0",
        "Web UI facade over the principal/session-owned Gemma workspace; no independent page or component state",
        &root,
    );
    let state = simd_json::serde::to_owned_value(&WebUiState::default())
        .expect("WebUiState default serializes");
    super::schemars_adapter::apply_state_defaults(&mut schema, &state);

    super::web_ui_methods::declare_methods(&mut schema);
    schema.dependencies = vec!["gemma_brain".to_owned()];

    schema
}

// ============================================================================
// TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state_plugins::common::oscal::validate_subid;
    use crate::state_plugins::schemars_adapter::schema_diffs;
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
    fn test_default_identity() {
        let identity = WebUiIdentity::default();
        assert_eq!(identity.name, "web_ui");
        assert_eq!(identity.version, "3.0.0");
        assert_eq!(identity.plugin_type, "ui");
        assert_eq!(identity.driver, "rust-embed");
    }

    #[test]
    fn test_default_tunables() {
        let tunables = WebUiTunables::default();
        assert!(tunables.enabled);
        assert!(tunables.compression);
        assert_eq!(tunables.theme, "dark");
        assert_eq!(tunables.cache_ttl, 86400);
    }

    #[test]
    fn test_default_capabilities() {
        let caps = WebUiCapabilities::default();
        assert!(caps.can_serve_static);
        assert!(caps.can_websocket);
        assert!(!caps.supports_hot_reload);
        assert!(!caps.requires_root);
    }

    #[test]
    fn test_immutable_paths() {
        assert!(WebUiPlugin::is_path_immutable("/identity/name"));
        assert!(WebUiPlugin::is_path_immutable("/identity/plugin_type"));
        assert!(!WebUiPlugin::is_path_immutable("/tunables/enabled"));
        assert!(!WebUiPlugin::is_path_immutable("/tunables/theme"));
    }

    #[test]
    fn test_property_schema() {
        let schema = WebUiTunables::property_schema();
        assert!(schema.contains(&"enabled".to_string()));
        assert!(schema.contains(&"theme".to_string()));
        assert!(schema.contains(&"websocket".to_string()));
    }

    #[tokio::test]
    async fn generic_lifecycle_hooks_never_claim_workspace_effects() {
        let plugin = WebUiPlugin::new();
        let current = simd_json::serde::to_owned_value(WebUiState::default()).unwrap();
        let mut desired_state = WebUiState::default();
        desired_state.tunables.theme = "light".into();
        let desired = simd_json::serde::to_owned_value(desired_state).unwrap();
        assert!(plugin.calculate_diff(&current, &desired).await.is_err());
        let diff = StateDiff {
            plugin: plugin.name().into(),
            actions: Vec::new(),
            metadata: op_state::DiffMetadata {
                timestamp: 0,
                current_hash: String::new(),
                desired_hash: String::new(),
            },
        };
        assert!(plugin.apply_state(&diff).await.is_err());
        assert!(plugin.verify_state(&desired).await.is_err());
        assert!(plugin.create_checkpoint().await.is_err());
        let checkpoint = Checkpoint {
            id: "untrusted-fixture".into(),
            plugin: plugin.name().into(),
            timestamp: 0,
            state_snapshot: simd_json::json!(null),
            backend_checkpoint: None,
        };
        assert!(plugin.rollback(&checkpoint).await.is_err());
        let capabilities = StatePlugin::capabilities(&plugin);
        assert!(!capabilities.supports_rollback);
        assert!(!capabilities.supports_checkpoints);
        assert!(!capabilities.supports_verification);
        assert!(!capabilities.atomic_operations);
    }

    #[test]
    fn all_subids_are_valid() {
        let root = serde_json::to_value(schemars::schema_for!(WebUiState))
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
    crate::default_registry::PluginReg::new("web_ui", |_ctx| std::sync::Arc::new(WebUiPlugin::new()))
}

// Source-owned Jev field context. Candidate classifications require review.
inventory::submit! {
    op_blob::field_context::PluginFieldContexts {
        plugin_id: "web_ui",
        contract_sha256: "3eef636a185a51333188a9d253cfd06dda962b1e0fbb92fcb8df750467281e7e",
        annotations_json: r####"{
"group#2703f2b434f33371c53bb69110f3cda125851719a525dfa55d5f7bf2ba3d0777":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"application_component","ip":[40,960],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"2703f2b434f33371c53bb69110f3cda125851719a525dfa55d5f7bf2ba3d0777","st":[57,830,3],"unstructured":"yes","targets":["state#/fields/identity/field_type/object/name"]},
"group#5d5fadbb4339b6fbeb3a8dd4accfeb5388304c0eb9e04556bc80dcca0bd9e4ef":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_ef5e4305ff3561fbd47075af_structured-v3_0","chunk_sha256":"bcd48b154e3524f712312f9d8b37c620171d6a9aae5fd6e9727edd1a42cc98ca","source_sha256":"ad76d5f8c1e8b82d9ecf14eecb124d6ce671a2df6e3ac7d80dbd3cd7c58cc2e0","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-to-policy/3b29242c6313395278dc521426e5ed301a3a12c8/go/docs/ocm/oscal/component-definition.json","version_id":"ver_ef5e4305ff3561fbd47075af"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":600,"context":"application_component"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"5d5fadbb4339b6fbeb3a8dd4accfeb5388304c0eb9e04556bc80dcca0bd9e4ef","st":[76,960,1],"unstructured":"yes","targets":["state#/fields/identity/field_type/object/version"]},
"group#5c6d2e7a9195b34c75a1c84bd51d6296ba5a8b421311492095bd0e0ceeb5aab8":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"application_component","ip":[20,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5c6d2e7a9195b34c75a1c84bd51d6296ba5a8b421311492095bd0e0ceeb5aab8","st":[19,790,3],"unstructured":"yes","targets":["state#/fields/identity/field_type/object/plugin_type"]},
"group#c81094d64ed54eedaf4ff1477e1a7562f02e2e0a208d2a232ec7a9620a4c0956":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"application_component","ip":[40,960],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"c81094d64ed54eedaf4ff1477e1a7562f02e2e0a208d2a232ec7a9620a4c0956","st":[57,320,3],"unstructured":"yes","targets":["state#/fields/identity/field_type/object/driver"]},
"group#8cab0e0b4d391fc1fd60c16e72a9324a9b638ad3c40bc49e29d50ae774737438":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"application_component","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"8cab0e0b4d391fc1fd60c16e72a9324a9b638ad3c40bc49e29d50ae774737438","st":[1,1000,3],"unstructured":"no","targets":["state#/fields/tunables/field_type/object/enabled"]},
"group#cb5d98705d0b8ae862eec3cd71f5701b0f16e3d31bce00b4f4c286466b5d4d16":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"application_component","ip":[20,980],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"cb5d98705d0b8ae862eec3cd71f5701b0f16e3d31bce00b4f4c286466b5d4d16","st":[3,940,3],"unstructured":"yes","targets":["state#/fields/tunables/field_type/object/cors_origins"]},
"group#f9bb3247a70895e24c4898a8f17f75bf2d9794a827ad50d527b435389198f6bf":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"application_component","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f9bb3247a70895e24c4898a8f17f75bf2d9794a827ad50d527b435389198f6bf","st":[1,1000,3],"unstructured":"no","targets":["state#/fields/tunables/field_type/object/compression"]},
"group#b106b41ba37853e1cf3e5e2df2505571c7d1a5ca2c77f6c40483c8247dec43a2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"b106b41ba37853e1cf3e5e2df2505571c7d1a5ca2c77f6c40483c8247dec43a2","st":[17,990,3],"unstructured":"no","targets":["state#/fields/tunables/field_type/object/cache_ttl"]},
"group#9bb6b85c31e9ed2519c092af5c2811d7381c8bc55d829cd9bad13a6b28a22bf8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"application_component","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"9bb6b85c31e9ed2519c092af5c2811d7381c8bc55d829cd9bad13a6b28a22bf8","st":[66,770,3],"unstructured":"yes","targets":["state#/fields/tunables/field_type/object/theme"]},
"group#0bd182845489c06f3accc1e8092d662c194532cec6dd4d461ca56a904a2a6719":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"application_component","ip":[50,950],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"0bd182845489c06f3accc1e8092d662c194532cec6dd4d461ca56a904a2a6719","st":[35,1000,3],"unstructured":"yes","targets":["state#/fields/tunables/field_type/object/feature_flags"]},
"group#84be39f2b01a5fdebc62b68f2bff4215c0b6c84277dc962829a143f060cd6192":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"application_component","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"84be39f2b01a5fdebc62b68f2bff4215c0b6c84277dc962829a143f060cd6192","st":[65,1000,3],"unstructured":"unresolved","targets":["state#/fields/tunables/field_type/object/websocket"]},
"group#f0720748f0cc278ae8d33f78b8e075a67fca9eecc30ef8472b77b5244f96c60f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"application_component","ip":[20,980],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f0720748f0cc278ae8d33f78b8e075a67fca9eecc30ef8472b77b5244f96c60f","st":[65,1000,3],"unstructured":"unresolved","targets":["state#/fields/tunables/field_type/object/api"]},
"group#874bfc4a3d579df282d009c9c9952f8aed15424702a93a8e5c08ac22ec62ed42":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"application_component","ip":[30,970],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"874bfc4a3d579df282d009c9c9952f8aed15424702a93a8e5c08ac22ec62ed42","st":[65,1000,3],"unstructured":"yes","targets":["state#/fields/tunables/field_type/object/security"]},
"group#6de0dcf54bc13039c061b388dad3d747dac626c541f794e95d139cabb4356afd":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"application_component","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"6de0dcf54bc13039c061b388dad3d747dac626c541f794e95d139cabb4356afd","st":[1,1000,3],"unstructured":"no","targets":["state#/fields/tunables/field_type/object/websocket/field_type/object/enabled"]},
"group#5eb55c4bbf3a7bc37113175625757874630a58178c01cb49c60db91515cc87f7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"application_component","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"5eb55c4bbf3a7bc37113175625757874630a58178c01cb49c60db91515cc87f7","st":[8,980,3],"unstructured":"no","targets":["state#/fields/tunables/field_type/object/websocket/field_type/object/max_connections"]},
"group#89127958d7116cb41243d616e86726d1ae6672fc5fce6143544a3a94a75a84ac":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"application_component","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"89127958d7116cb41243d616e86726d1ae6672fc5fce6143544a3a94a75a84ac","st":[17,990,3],"unstructured":"no","targets":["state#/fields/tunables/field_type/object/websocket/field_type/object/ping_interval_ms"]},
"group#083e9ef2af8ba603c7102f808508810fa25f1311383ee539640e5e637c070b9f":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"application_component","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"083e9ef2af8ba603c7102f808508810fa25f1311383ee539640e5e637c070b9f","st":[62,990,3],"unstructured":"no","targets":["state#/fields/tunables/field_type/object/websocket/field_type/object/message_size_limit"]},
"group#2f6f83b9d2e108c79b3584314b11449efa78e94f2fd5db9281afa5332c0c4716":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"2f6f83b9d2e108c79b3584314b11449efa78e94f2fd5db9281afa5332c0c4716","st":[36,570,3],"unstructured":"no","targets":["state#/fields/tunables/field_type/object/api/field_type/object/rate_limit_rps"]},
"group#e40b51a27386022e0551305895c84384ca0b9c3bbc87da7bc379481000d2c798":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"application_component","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e40b51a27386022e0551305895c84384ca0b9c3bbc87da7bc379481000d2c798","st":[17,980,3],"unstructured":"no","targets":["state#/fields/tunables/field_type/object/api/field_type/object/timeout_ms"]},
"group#019d2bae5bb85112893922b28ea7115cf33bb4d95999a7d2bd91063a32446f5a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"application_component","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"019d2bae5bb85112893922b28ea7115cf33bb4d95999a7d2bd91063a32446f5a","st":[62,970,3],"unstructured":"unresolved","targets":["state#/fields/tunables/field_type/object/api/field_type/object/max_payload_bytes"]},
"group#27de30f1aa5ed1558baebe34868648d3f159845e4c1ce964a809838e2c865aad":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_8353","chunk_sha256":"f6a45d4acde9ee40a5d5904054926333740ffa1bf7d681cb47d28e447aecc9c9","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":840,"context":"identity_access","decisions":{"linkable_pii":[960,2380]},"pii":[50,960]},"rubric":"field-context-v5-semantic-choice","secret":"no","semantic_role":"unresolved","source_fingerprint":"27de30f1aa5ed1558baebe34868648d3f159845e4c1ce964a809838e2c865aad","st":[1,1000,3],"unstructured":"no","targets":["state#/fields/tunables/field_type/object/security/field_type/object/require_auth"]},
"group#a7dfcb9890b0d29d7990b676f12e5ed2a77f8ced176b310934023c0662535971":{"direct_pii":"no","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"identity_access","decisions":{"direct_pii":[980,2280],"linkable_pii":[980,2280],"secret":[890,2230]},"ip":[10,990],"pii":[80,930]},"rubric":"field-context-v5-semantic-choice","secret":"no","semantic_role":"unresolved","source_fingerprint":"a7dfcb9890b0d29d7990b676f12e5ed2a77f8ced176b310934023c0662535971","st":[17,990,3],"unstructured":"no","targets":["state#/fields/tunables/field_type/object/security/field_type/object/session_ttl_seconds"]},
"group#1f5d93e7b9e9e338c1e8298ae348b642cdc2aa76b9181e84f8fc696b76910552":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"1f5d93e7b9e9e338c1e8298ae348b642cdc2aa76b9181e84f8fc696b76910552","st":[1,1000,3],"unstructured":"no","targets":["state#/fields/tunables/field_type/object/security/field_type/object/csrf_enabled"]},
"group#24dc85f93508de313d4be4cea6d53e9770bc912846e6d50a5d376962a5753adf":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"application_component","ip":[60,940],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"24dc85f93508de313d4be4cea6d53e9770bc912846e6d50a5d376962a5753adf","st":[66,950,3],"unstructured":"yes","targets":["state#/fields/tunables/field_type/object/security/field_type/object/csp_policy"]},
"group#ca7eb18198d29f216517b8f61b3c4766e4857fb8e30937e576af6749111a4bda":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ca7eb18198d29f216517b8f61b3c4766e4857fb8e30937e576af6749111a4bda","st":[1,1000,3],"unstructured":"no","targets":["state#/fields/capabilities/field_type/object/can_serve_static"]},
"group#696614b602cf086eb08a43778562024cfd34dc923f367a7797ab0d30ed8d1b39":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"application_component","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"696614b602cf086eb08a43778562024cfd34dc923f367a7797ab0d30ed8d1b39","st":[1,990,3],"unstructured":"no","targets":["state#/fields/capabilities/field_type/object/can_proxy_api"]},
"group#607884153d4b89bf58f5a6803f0beaed974436500d40f4f9eb8ca81a06c287ee":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"607884153d4b89bf58f5a6803f0beaed974436500d40f4f9eb8ca81a06c287ee","st":[1,1000,3],"unstructured":"no","targets":["state#/fields/capabilities/field_type/object/can_websocket"]},
"group#0559dec5951bda00c8f5959cb21c3244af1ca50081357bc902da543cab6a88ad":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"application_component","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0559dec5951bda00c8f5959cb21c3244af1ca50081357bc902da543cab6a88ad","st":[1,1000,3],"unstructured":"no","targets":["state#/fields/capabilities/field_type/object/can_sse"]},
"group#3e130fb49f2639539037a9c4b9691099a7b57601a975a9a811dd60641ab292d9":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"3e130fb49f2639539037a9c4b9691099a7b57601a975a9a811dd60641ab292d9","st":[1,1000,3],"unstructured":"no","targets":["state#/fields/capabilities/field_type/object/supports_hot_reload"]},
"group#6075d7c0c465f3f1115156621b21778e373883173bf7d071d7e36941ca38ee91":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"6075d7c0c465f3f1115156621b21778e373883173bf7d071d7e36941ca38ee91","st":[1,1000,3],"unstructured":"no","targets":["state#/fields/capabilities/field_type/object/supports_compression"]},
"group#8c965efa2b592ff04f8d8f1a1e515c5c30b12016b5ca8dd17895081cab3adde2":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_3061","chunk_sha256":"ca013824a69dab966a432e56efb73c9cbbcdc3c7faf5315f3f15aaf1d3e3b252","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":580,"context":"application_component"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"8c965efa2b592ff04f8d8f1a1e515c5c30b12016b5ca8dd17895081cab3adde2","st":[1,990,3],"unstructured":"no","targets":["state#/fields/capabilities/field_type/object/requires_root"]},
"group#3773e9ccba70e5fba88627e59f1bbf7b17d4028a33fefacd58d9260cb62a1658":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_11644","chunk_sha256":"d14084204defbf7726de2ae65c235589cc5dc1262aef3a235b1e1dbe9878c6ea","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":730,"context":"application_component"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"3773e9ccba70e5fba88627e59f1bbf7b17d4028a33fefacd58d9260cb62a1658","st":[3,1000,3],"unstructured":"yes","targets":["state#/fields/capabilities/field_type/object/supported_platforms"]},
"group#0d501424cae4a3d878a3e06941e813b4c3ade8517a34402cbe4ef862b12b9b51":{"direct_pii":"unresolved","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_a4bf287e6c75ef47a792e631_structured-v2_2062","chunk_sha256":"7637b0443f22057266dcaa5f7a559358649128ec97af884a4d0257003e929968","source_sha256":"9324021d5d88aeb4ba8f52dd225321bbc64ccc52af0270f9c1b26f1be18ed8ea","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_a4bf287e6c75ef47a792e631"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"identity_access","pii":[1440,420]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"0d501424cae4a3d878a3e06941e813b4c3ade8517a34402cbe4ef862b12b9b51","st":[65,1000,3],"unstructured":"yes","targets":["state#/fields/identity"]},
"group#b6cd98b9ecd127f10021f0670749b46778f9c2fbca10d6433afe879dd56436a1":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_501fd17bf51db5d87b4098e1_structured-v2_1437","chunk_sha256":"a234b1f065e939900ac08ffca8ae847d88d630ce32d7e0a5477145092b275fa7","source_sha256":"315eab4d8dab69940b20f818f476416be8b990eb18233a0e761b3126a53da626","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_501fd17bf51db5d87b4098e1"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":840,"context":"application_component"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"b6cd98b9ecd127f10021f0670749b46778f9c2fbca10d6433afe879dd56436a1","st":[65,570,3],"unstructured":"yes","targets":["state#/fields/tunables"]},
"group#8cda4e3b412f1d28aec2e4afb56efcf5840f6e2bfcb9e6c944c5e94ada2fce0c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"application_component","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8cda4e3b412f1d28aec2e4afb56efcf5840f6e2bfcb9e6c944c5e94ada2fce0c","st":[35,570,3],"unstructured":"yes","targets":["state#/fields/capabilities"]},
"group#e2c126ee75c850f2e54839d8955bdafcaaa4bc4df1c43f8da741c27385293dac":{"direct_pii":"unresolved","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_517","chunk_sha256":"7b32208caff85676dcbda8c8161fe435a91a288c74697c4eb7ede1465f853cb9","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"identity_access","pii":[1640,260]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"e2c126ee75c850f2e54839d8955bdafcaaa4bc4df1c43f8da741c27385293dac","st":[72,950,3],"unstructured":"yes","targets":["state#/fields/actor_id"]},
"group#aa009b4bb203ece5c073c43de1a9166493aa220414c03d3d2fd8806974814eb0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"application_component","ip":[20,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"aa009b4bb203ece5c073c43de1a9166493aa220414c03d3d2fd8806974814eb0","st":[66,690,3],"unstructured":"yes","targets":["state#/fields/capabilities/field_type/object/supported_platforms/field_type/array"]},
"group#90fd123c07afc21a04a8507cea0330ad0b800e515af08d62b8013864db93ca54":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"identity_access","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"90fd123c07afc21a04a8507cea0330ad0b800e515af08d62b8013864db93ca54","st":[47,760,3],"unstructured":"yes","targets":["state#/fields/capability_id"]},
"group#0d0fab983dc19de9c1fdafbd880ab54e13438d9edafb5bdaa28823ebba9e78f7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"application_component","ip":[20,990],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"0d0fab983dc19de9c1fdafbd880ab54e13438d9edafb5bdaa28823ebba9e78f7","st":[71,470,3],"unstructured":"yes","targets":["state#/fields/tunables/field_type/object/cors_origins/field_type/array"]},
"group#5b5a6893b3eab6d82921b3dba4ff540f40e36eacd9b70bdabbc0c05e014d63cf":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"5b5a6893b3eab6d82921b3dba4ff540f40e36eacd9b70bdabbc0c05e014d63cf","st":[1,1000,3],"unstructured":"no","targets":["state#/fields/tunables/field_type/object/feature_flags/field_type/map"]},
"group#d4fe445ca64e43f318570b94d58b853c30e670355104480f82a06d97270b605e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"structural_metadata","ip":[20,980],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d4fe445ca64e43f318570b94d58b853c30e670355104480f82a06d97270b605e","st":[5,940,3],"unstructured":"yes","targets":["state#/fields/tunables/field_type/object/feature_flags/field_type/map/@key"]},
"group#130425cbb120417dd87e0294e9b62820ec3e20e48d6b882bc74f71c3d0e172c1":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"workflow_operation","ip":[30,970],"pii":[430,570]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"130425cbb120417dd87e0294e9b62820ec3e20e48d6b882bc74f71c3d0e172c1","st":[65,1000,2],"unstructured":"yes","targets":["method_input:handle_event#/methods/handle_event/args"]},
"group#fddb04e8ad5c05b8039f76250b9654226fcaa903132ef9a1c151a4c477bd49d1":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"code_schema","ip":[80,930],"pii":[140,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"fddb04e8ad5c05b8039f76250b9654226fcaa903132ef9a1c151a4c477bd49d1","st":[58,1000,2],"unstructured":"no","targets":["method_input:handle_event#/methods/handle_event/args/additionalProperties"]},
"group#8778add7cde0dc9a47d1954c5794d66a196f0d10abad7d8dd7b30a94ba8f1719":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"workflow_operation","ip":[20,980],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"8778add7cde0dc9a47d1954c5794d66a196f0d10abad7d8dd7b30a94ba8f1719","st":[57,870,3],"unstructured":"yes","targets":["method_input:handle_event#/methods/handle_event/args/properties/element_id"]},
"group#d08341353f8977a7008357a406862fb2e1626de3f86a6a4066cee499b75cf9bc":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_fd9a0b4cef798d0217e1701d_structured-v3_53","chunk_sha256":"e66f188df46a9d947583724dbbb8f717eb9414cf671a6dad2bc05fc94580971a","source_sha256":"9dabcd5445380d403372eca035563a4d76b407f59658489ad4d057d78a074e90","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/docs/content/demos/csx/baseline-reviewer/catalog-with-profile-ui.sef.json","version_id":"ver_fd9a0b4cef798d0217e1701d"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":940,"context":"workflow_operation"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"d08341353f8977a7008357a406862fb2e1626de3f86a6a4066cee499b75cf9bc","st":[66,660,3],"unstructured":"yes","targets":["method_input:handle_event#/methods/handle_event/args/properties/event"]},
"group#cc972607724885cc6fe56d028749a31796d3abef7abf470c787801e5c036e537":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"workflow_operation","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cc972607724885cc6fe56d028749a31796d3abef7abf470c787801e5c036e537","st":[76,620,3],"unstructured":"no","targets":["method_input:handle_event#/methods/handle_event/args/properties/expected_revision"]},
"group#c58a2bacc6e6b60c44cc44821cde0b4f2723a80cc69661f0c41d9e3e77aa90d3":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"structural_metadata","ip":[40,960],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c58a2bacc6e6b60c44cc44821cde0b4f2723a80cc69661f0c41d9e3e77aa90d3","st":[57,920,3],"unstructured":"yes","targets":["method_input:handle_event#/methods/handle_event/args/properties/spec_id"]},
"group#c8c71729fa78b7b1bbbb028b795f3c531349b2f8c3c466489c2dc5497d25fab0":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"code_schema","ip":[120,890],"pii":[180,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c8c71729fa78b7b1bbbb028b795f3c531349b2f8c3c466489c2dc5497d25fab0","st":[65,1000,2],"unstructured":"yes","targets":["method_result:handle_event#/methods/handle_event/returns"]},
"group#86a789091c8c7d63c70660e17d09d7970cbdb24ad5cca0b076da05fb4c7ca7b6":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"code_schema","ip":[140,860],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"86a789091c8c7d63c70660e17d09d7970cbdb24ad5cca0b076da05fb4c7ca7b6","st":[65,900,3],"unstructured":"no","targets":["method_result:handle_event#/methods/handle_event/returns/$defs/UiSpecRecord","method_result:render_page#/methods/render_page/returns/$defs/UiSpecRecord","method_result:update_component#/methods/update_component/returns/$defs/UiSpecRecord"]},
"group#4c72d269838b1be18a52891cdc798403fd92cf144061ddd75c003a509b46179d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"code_schema","ip":[100,910],"pii":[140,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4c72d269838b1be18a52891cdc798403fd92cf144061ddd75c003a509b46179d","st":[58,1000,2],"unstructured":"no","targets":["method_result:handle_event#/methods/handle_event/returns/$defs/UiSpecRecord/additionalProperties","method_result:render_page#/methods/render_page/returns/$defs/UiSpecRecord/additionalProperties","method_result:update_component#/methods/update_component/returns/$defs/UiSpecRecord/additionalProperties"]},
"group#f0fa7c67fd69545d0a8bcdf3aeeaa95b51e5cc9feb5a87550b68b737a23523b5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"structural_metadata","ip":[20,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"f0fa7c67fd69545d0a8bcdf3aeeaa95b51e5cc9feb5a87550b68b737a23523b5","st":[26,990,3],"unstructured":"yes","targets":["method_result:handle_event#/methods/handle_event/returns/$defs/UiSpecRecord/properties/catalog_hash","method_result:render_page#/methods/render_page/returns/$defs/UiSpecRecord/properties/catalog_hash","method_result:update_component#/methods/update_component/returns/$defs/UiSpecRecord/properties/catalog_hash"]},
"group#2fb20117fd3decd4a575294c8bffe6492a86cd61829e67997c44eae10cf90395":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"structural_metadata","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"2fb20117fd3decd4a575294c8bffe6492a86cd61829e67997c44eae10cf90395","st":[68,940,3],"unstructured":"no","targets":["method_result:handle_event#/methods/handle_event/returns/$defs/UiSpecRecord/properties/created_at","method_result:render_page#/methods/render_page/returns/$defs/UiSpecRecord/properties/created_at","method_result:update_component#/methods/update_component/returns/$defs/UiSpecRecord/properties/created_at"]},
"group#14a0c84fb7f2b69e0c8a713e325f4f9bb4d02b0ce52975a13475391d924abee1":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_17","chunk_sha256":"bbe4a7bb9b405dc466cb0ac8d3a7ed8f81a093fa42b862d6b9b7be754b29083b","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"14a0c84fb7f2b69e0c8a713e325f4f9bb4d02b0ce52975a13475391d924abee1","st":[57,900,3],"unstructured":"yes","targets":["method_result:handle_event#/methods/handle_event/returns/$defs/UiSpecRecord/properties/id","method_result:render_page#/methods/render_page/returns/$defs/UiSpecRecord/properties/id","method_result:update_component#/methods/update_component/returns/$defs/UiSpecRecord/properties/id"]},
"group#3f18ca22268855ac25a6ae91210216b193597b4132c85e1c52c5d727c66899b5":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"structural_metadata","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3f18ca22268855ac25a6ae91210216b193597b4132c85e1c52c5d727c66899b5","st":[76,940,3],"unstructured":"no","targets":["method_result:handle_event#/methods/handle_event/returns/$defs/UiSpecRecord/properties/revision","method_result:render_page#/methods/render_page/returns/$defs/UiSpecRecord/properties/revision","method_result:update_component#/methods/update_component/returns/$defs/UiSpecRecord/properties/revision"]},
"group#08808a4981637fd3a5d1a4edc2e73896af56cd23a6323fee13f5af3dcd4d7d08":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":280,"context":"application_component","ip":[250,760],"pii":[250,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"08808a4981637fd3a5d1a4edc2e73896af56cd23a6323fee13f5af3dcd4d7d08","st":[6,480,3],"unstructured":"yes","targets":["method_result:handle_event#/methods/handle_event/returns/$defs/UiSpecRecord/properties/spec","method_result:render_page#/methods/render_page/returns/$defs/UiSpecRecord/properties/spec","method_result:update_component#/methods/update_component/returns/$defs/UiSpecRecord/properties/spec"]},
"group#9313ff2ce5af67d518a90fdafcc3849e2e44c8a374058e1524078d90f17f6256":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"structural_metadata","ip":[40,970],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9313ff2ce5af67d518a90fdafcc3849e2e44c8a374058e1524078d90f17f6256","st":[3,1000,3],"unstructured":"yes","targets":["method_result:handle_event#/methods/handle_event/returns/$defs/UiSpecRecord/properties/tags","method_result:render_page#/methods/render_page/returns/$defs/UiSpecRecord/properties/tags","method_result:update_component#/methods/update_component/returns/$defs/UiSpecRecord/properties/tags"]},
"group#5e0d941f2ebe3a1243196ee110b8abee6db332db1ca9b36480a28a6e67e245f5":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"structural_metadata","ip":[40,970],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5e0d941f2ebe3a1243196ee110b8abee6db332db1ca9b36480a28a6e67e245f5","st":[66,980,3],"unstructured":"yes","targets":["method_result:handle_event#/methods/handle_event/returns/$defs/UiSpecRecord/properties/tags/items","method_result:render_page#/methods/render_page/returns/$defs/UiSpecRecord/properties/tags/items","method_result:update_component#/methods/update_component/returns/$defs/UiSpecRecord/properties/tags/items"]},
"group#3fc0d5cfa98d8abe7a98fb68ebf2ddec73fec67dda67c4afd481531b78498e94":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_8a7c1cd4af7964e33b9b6e46_structured-v3_19","chunk_sha256":"73581eb23297a61bca0235e52fd6289a64e746bec0b4e822ac99b4aa7faf516d","source_sha256":"5b8f6f9b8117bb42ad8466d11d1695f0be9cc31350c2a3aea770614d96d70d3f","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_mapping_schema.json","version_id":"ver_8a7c1cd4af7964e33b9b6e46"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":770,"context":"structural_metadata"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"3fc0d5cfa98d8abe7a98fb68ebf2ddec73fec67dda67c4afd481531b78498e94","st":[68,930,3],"unstructured":"no","targets":["method_result:handle_event#/methods/handle_event/returns/$defs/UiSpecRecord/properties/updated_at","method_result:render_page#/methods/render_page/returns/$defs/UiSpecRecord/properties/updated_at","method_result:update_component#/methods/update_component/returns/$defs/UiSpecRecord/properties/updated_at"]},
"group#1388b3e3d2b9df35e7bc35504df2610cd44c32c1708ad01199f4265e13a32c42":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"code_schema","ip":[40,970],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1388b3e3d2b9df35e7bc35504df2610cd44c32c1708ad01199f4265e13a32c42","st":[58,1000,2],"unstructured":"no","targets":["method_result:handle_event#/methods/handle_event/returns/additionalProperties"]},
"group#1f56d3f5863624f8500b18dc3d1464a5c0f44f4d97949e9925d837e78231b694":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_154","chunk_sha256":"a086fd564d4dca09ea67a3b479b724433004764ea5e0c04316792d3a8c8e03e4","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":920,"context":"workflow_operation"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"action","source_fingerprint":"1f56d3f5863624f8500b18dc3d1464a5c0f44f4d97949e9925d837e78231b694","st":[66,770,3],"unstructured":"yes","targets":["method_result:handle_event#/methods/handle_event/returns/properties/action"]},
"group#9ed05f821fd2eb3f7dbae12194010b5cde2a6e76af3c26397c86129cdc9a5995":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"structural_metadata","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9ed05f821fd2eb3f7dbae12194010b5cde2a6e76af3c26397c86129cdc9a5995","st":[76,710,3],"unstructured":"no","targets":["method_result:handle_event#/methods/handle_event/returns/properties/document_revision"]},
"group#44eb027cd778537e1f3d1f0b4d27409d12f4642a70e75f2d0a8b5007c7c9433f":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"workflow_operation","ip":[10,990],"pii":[240,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"44eb027cd778537e1f3d1f0b4d27409d12f4642a70e75f2d0a8b5007c7c9433f","st":[66,460,3],"unstructured":"yes","targets":["method_result:handle_event#/methods/handle_event/returns/properties/event"]},
"group#7e94e9a9ff2a39cc2dcd6e5292aa53a04a4ee519356eb8e48c133d096770bf3c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"workflow_operation","ip":[120,880],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7e94e9a9ff2a39cc2dcd6e5292aa53a04a4ee519356eb8e48c133d096770bf3c","st":[59,520,3],"unstructured":"unresolved","targets":["method_result:handle_event#/methods/handle_event/returns/properties/spec"]},
"group#b459b4042e2e450a13b617c40910ad8fdfee7ca454c378f7d58d411bdd2e94b4":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"structural_metadata","ip":[60,950],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b459b4042e2e450a13b617c40910ad8fdfee7ca454c378f7d58d411bdd2e94b4","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:render_page#/methods/render_page/args"]},
"group#3537a966fc5f5094ca5659383be6b9eb35cc92cff2a90237c9fd7ed1b4ac4355":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"code_schema","ip":[20,980],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3537a966fc5f5094ca5659383be6b9eb35cc92cff2a90237c9fd7ed1b4ac4355","st":[58,1000,2],"unstructured":"no","targets":["method_input:render_page#/methods/render_page/args/additionalProperties"]},
"group#6ca8da520f20291e58d932259121713c9c1100d40652e0b3399c787fa10cfa68":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"structural_metadata","ip":[30,970],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6ca8da520f20291e58d932259121713c9c1100d40652e0b3399c787fa10cfa68","st":[57,940,3],"unstructured":"yes","targets":["method_input:render_page#/methods/render_page/args/properties/spec_id"]},
"group#848ff5b6e38fc19a2e49596ad6e0fe8692e8095aed0c1412e34a47789af1036c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"structural_metadata","ip":[80,930],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"848ff5b6e38fc19a2e49596ad6e0fe8692e8095aed0c1412e34a47789af1036c","st":[65,1000,2],"unstructured":"no","targets":["method_result:render_page#/methods/render_page/returns"]},
"group#491c3df6c3024f5e059ff5e63caf16dfcae8be97e1eaea5ec8da62b7caf47977":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"code_schema","ip":[20,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"491c3df6c3024f5e059ff5e63caf16dfcae8be97e1eaea5ec8da62b7caf47977","st":[58,1000,2],"unstructured":"no","targets":["method_result:render_page#/methods/render_page/returns/additionalProperties"]},
"group#71f17b9bbddead553d2bf77fc5a1a76774713e05751a8b06795d0c445297943f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"71f17b9bbddead553d2bf77fc5a1a76774713e05751a8b06795d0c445297943f","st":[1,1000,3],"unstructured":"no","targets":["method_result:render_page#/methods/render_page/returns/properties/render_admitted"]},
"group#c9328bddc1fd3e0f22e0b67b8631f0f085255aa7c9ed98027e2ce9de033b40f8":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"application_component","ip":[130,870],"pii":[130,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c9328bddc1fd3e0f22e0b67b8631f0f085255aa7c9ed98027e2ce9de033b40f8","st":[65,520,3],"unstructured":"no","targets":["method_result:render_page#/methods/render_page/returns/properties/spec"]},
"group#347909c848903ba04e89ef239723974b212d4af42de6aa4cc501b637cb3eba2b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"structural_metadata","ip":[70,940],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"347909c848903ba04e89ef239723974b212d4af42de6aa4cc501b637cb3eba2b","st":[59,1000,2],"unstructured":"unresolved","targets":["method_result:render_page#/methods/render_page/returns/properties/spec/anyOf/0"]},
"group#6ab0c386034efbddefd40d2eb68c12ce1900e82da2d6f18aa9ae2fad0a20ed8a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"structural_metadata","ip":[20,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6ab0c386034efbddefd40d2eb68c12ce1900e82da2d6f18aa9ae2fad0a20ed8a","st":[40,1000,2],"unstructured":"no","targets":["method_result:render_page#/methods/render_page/returns/properties/spec/anyOf/1"]},
"group#65eb6441598b7632dd06d7f607329cfce18fce986a5bbd33c1af0097d61342e6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"structural_metadata","ip":[90,910],"pii":[230,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"65eb6441598b7632dd06d7f607329cfce18fce986a5bbd33c1af0097d61342e6","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:update_component#/methods/update_component/args"]},
"group#7c3cdfc4b9678867314dadc855692536949f3a04b16d643d2063b78767f1a55d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"structural_metadata","ip":[30,970],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7c3cdfc4b9678867314dadc855692536949f3a04b16d643d2063b78767f1a55d","st":[58,1000,2],"unstructured":"no","targets":["method_input:update_component#/methods/update_component/args/additionalProperties"]},
"group#843ac6dbe195513db629e1901caa10955c79c2a6de5e5e8182459e1ee36ebdef":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"application_component","ip":[30,970],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"843ac6dbe195513db629e1901caa10955c79c2a6de5e5e8182459e1ee36ebdef","st":[57,930,3],"unstructured":"yes","targets":["method_input:update_component#/methods/update_component/args/properties/element_id"]},
"group#380585877d2de43d44860ed469efede2a213bb33b4cb6acaca3a62de677a59a5":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"structural_metadata","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"380585877d2de43d44860ed469efede2a213bb33b4cb6acaca3a62de677a59a5","st":[76,860,3],"unstructured":"no","targets":["method_input:update_component#/methods/update_component/args/properties/expected_revision"]},
"group#ad8376934b09736e1891756152bd419ef08a72f3f193db970cfcbaf02c3a48cc":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"application_component","ip":[180,830],"pii":[450,550]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ad8376934b09736e1891756152bd419ef08a72f3f193db970cfcbaf02c3a48cc","st":[6,460,3],"unstructured":"yes","targets":["method_input:update_component#/methods/update_component/args/properties/properties"]},
"group#8fafd22a5cc73994c44338ae38ecfde1128352ff0df729181dd896c212411e48":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"structural_metadata","ip":[20,980],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8fafd22a5cc73994c44338ae38ecfde1128352ff0df729181dd896c212411e48","st":[57,940,3],"unstructured":"yes","targets":["method_input:update_component#/methods/update_component/args/properties/spec_id"]},
"group#c50f06815aba2c5cafbd26566798be89a131ac0208cb2fa5d12cce9fc381b52c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"structural_metadata","ip":[90,920],"pii":[210,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c50f06815aba2c5cafbd26566798be89a131ac0208cb2fa5d12cce9fc381b52c","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:update_component#/methods/update_component/returns"]},
"group#146b5b39c887c02349f93e4ee156d35908f1817a2dd5e7701b660f067124a067":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"code_schema","ip":[40,960],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"146b5b39c887c02349f93e4ee156d35908f1817a2dd5e7701b660f067124a067","st":[58,1000,2],"unstructured":"no","targets":["method_result:update_component#/methods/update_component/returns/additionalProperties"]},
"group#5f2af8cf2f3b5ea966e168eda4d4f4d9501289cd324a19e61c56bdd091824c97":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"structural_metadata","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5f2af8cf2f3b5ea966e168eda4d4f4d9501289cd324a19e61c56bdd091824c97","st":[76,890,3],"unstructured":"no","targets":["method_result:update_component#/methods/update_component/returns/properties/document_revision"]},
"group#3549d10a6be508c74a857b01f396f8018494e4fed5a837c305d31c809f95acc6":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"application_component","ip":[160,850],"pii":[220,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"3549d10a6be508c74a857b01f396f8018494e4fed5a837c305d31c809f95acc6","st":[65,560,3],"unstructured":"yes","targets":["method_result:update_component#/methods/update_component/returns/properties/spec"]}
}"####,
    }
}
// End source-owned Jev field context.
