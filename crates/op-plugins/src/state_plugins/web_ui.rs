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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"application_component","ip":[40,960],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"1958de7a541f28423b1c7e404771a2e2c98bf4ff7a7c1843e38a015e4e67c314","st":[57,830,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Plugin name (immutable).
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.web-ui.identity.name@v1"))]
    pub name: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_ef5e4305ff3561fbd47075af_structured-v3_0","chunk_sha256":"bcd48b154e3524f712312f9d8b37c620171d6a9aae5fd6e9727edd1a42cc98ca","source_sha256":"ad76d5f8c1e8b82d9ecf14eecb124d6ce671a2df6e3ac7d80dbd3cd7c58cc2e0","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-to-policy/3b29242c6313395278dc521426e5ed301a3a12c8/go/docs/ocm/oscal/component-definition.json","version_id":"ver_ef5e4305ff3561fbd47075af"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":600,"context":"application_component"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"dcf71afd51dc0556c6c60f841aeafc4faed4c155cc6b1688058e0a044a0f4afe","st":[76,960,1],"unstructured":"yes","semantic_type_hint":"version"} */ /// Semantic version.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.web-ui.identity.version@v1"))]
    pub version: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"application_component","ip":[20,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"234d503c80a3caa6908a39bdb83cf68848877b8bced0484c9829c8c23f9e6fe1","st":[19,790,3],"unstructured":"yes","semantic_type_hint":"enum_discriminator"} */ /// Plugin classification.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.web-ui.identity.plugin-type@v1"))]
    pub plugin_type: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"application_component","ip":[40,960],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"1ab81a360cb37031d5d23a2de1fc13a20b11c571c2e0dc137aaf327116573055","st":[57,320,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Asset serving driver.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"application_component","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"eee38b9b6c05c903f081425f864b08ee0c7ce09ffb5fdc03aa5bc60b08aa246e","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// Whether UI serving is enabled.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.web-ui.tunables.enabled@v1"))]
    pub enabled: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"application_component","ip":[20,980],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"8d6f5119846d37c4f725877323437913c6cd1675a8f09105d96b19d9d0efa8d0","st":[3,940,3],"unstructured":"yes","semantic_type_hint":"collection"} */ /// CORS allowed origins.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.web-ui.tunables.cors-origins@v1"))]
    pub cors_origins: Vec<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"application_component","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"979b1d8f9f5c47c11c343d228f014f875513c42bbf603f30494e90169f11d41f","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// Enable gzip/brotli compression.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.web-ui.tunables.compression@v1"))]
    pub compression: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"697ff4965759aee49c33d9f185aa1224a9d99674d640fa674d57b2ee00faf841","st":[17,990,3],"unstructured":"no","semantic_type_hint":"duration"} */ /// Cache TTL for static assets (seconds).
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.web-ui.tunables.cache-ttl@v1"))]
    pub cache_ttl: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"application_component","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"fad1b3753b118d300561d2d934a0726839479db5cd421a3ade2b27114c549862","st":[66,770,3],"unstructured":"yes","semantic_type_hint":"text"} */ /// UI theme preference.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.web-ui.tunables.theme@v1"))]
    pub theme: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"application_component","ip":[50,950],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"c99e6a43967c1af37b23c9825a44c35af21a62790317c2c268b6b916b38dee05","st":[35,1000,3],"unstructured":"yes","semantic_type_hint":"map"} */ /// Feature flags for progressive rollout.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.web-ui.tunables.feature-flags@v1"))]
    pub feature_flags: HashMap<String, bool>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"application_component","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"90d8713ffa347efad0992899959e935af5e7feac8e3a70a2683cb397be4c9982","st":[65,1000,3],"unstructured":"unresolved","semantic_type_hint":"structured_record"} */ /// WebSocket configuration.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.web-ui.tunables.websocket@v1"))]
    pub websocket: WebSocketConfig,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"application_component","ip":[20,980],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"946c6c477298da05c3d7957d5bf573b26540b6e69c1f0c30bf69b3a45facccba","st":[65,1000,3],"unstructured":"unresolved","semantic_type_hint":"structured_record"} */ /// API configuration.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.web-ui.tunables.api@v1"))]
    pub api: ApiConfig,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"application_component","ip":[30,970],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"034876bce66ce640db4344d9dba5c95163c3f930c0b608a20eedea40ce3301ef","st":[65,1000,3],"unstructured":"yes","semantic_type_hint":"structured_record"} */ /// Security configuration.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"application_component","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"6f0171a1cac2b0852b1b69e634a9b1dd23e65cd55905f939ef8c01b060d246c3","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// Whether WebSocket is enabled.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.web-ui.websocket.enabled@v1"))]
    pub enabled: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"application_component","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"adda5b7308f709c0732849061d08513f7025f3aebbc080b3940634fe1bbd90d7","st":[8,980,3],"unstructured":"no","semantic_type_hint":"count"} */ /// Maximum concurrent WebSocket connections.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.web-ui.websocket.max-connections@v1"))]
    pub max_connections: u32,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"application_component","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"dfdabc7cd4aaca7440fe147239f85e3de64a61c91115490d9ea8e5bbbb005941","st":[17,990,3],"unstructured":"no","semantic_type_hint":"duration"} */ /// Ping interval in milliseconds.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.web-ui.websocket.ping-interval-ms@v1"))]
    pub ping_interval_ms: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"application_component","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"d1dfc970b63e2e6d5e055a454330332de36ff572db441114a9dc8f850fd90c9c","st":[62,990,3],"unstructured":"no","semantic_type_hint":"size"} */ /// Maximum inbound message size in bytes.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"2b8d3c4408c9d81f78f827d418aec1b23914cd221d4ea424be1d2ad65e833132","st":[36,570,3],"unstructured":"no","semantic_type_hint":"unknown"} */ /// Rate limit in requests per second.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.web-ui.api.rate-limit-rps@v1"))]
    pub rate_limit_rps: u32,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"application_component","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"029596e3710026349ce02e39f4489b95786697ca3efb6a476df46fc008a84605","st":[17,980,3],"unstructured":"no","semantic_type_hint":"duration"} */ /// Request timeout in milliseconds.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.web-ui.api.timeout-ms@v1"))]
    pub timeout_ms: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"application_component","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6a8f12b2827e5c88e28b76a9ed4743f4555b144e2a15609000d7857527d99359","st":[62,970,3],"unstructured":"unresolved","semantic_type_hint":"size"} */ /// Maximum request payload size in bytes.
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
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_8353","chunk_sha256":"f6a45d4acde9ee40a5d5904054926333740ffa1bf7d681cb47d28e447aecc9c9","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":840,"context":"identity_access","decisions":{"linkable_pii":[960,2380]},"pii":[50,960]},"rubric":"field-context-v5-semantic-choice","secret":"no","semantic_role":"unresolved","source_fingerprint":"bc28fd8d108ee589a0fced65bb6f216da74395f859c09a86fe96549d55e0f6fd","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// Whether authentication is required.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.web-ui.security.require-auth@v1"))]
    pub require_auth: bool,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"identity_access","decisions":{"direct_pii":[980,2280],"linkable_pii":[980,2280],"secret":[890,2230]},"ip":[10,990],"pii":[80,930]},"rubric":"field-context-v5-semantic-choice","secret":"no","semantic_role":"unresolved","source_fingerprint":"1a8dcaa5d5d96f11299511d141a11a63d4565037d421a931e571d360bf16868b","st":[17,990,3],"unstructured":"no","semantic_type_hint":"duration"} */ /// Session TTL in seconds.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.web-ui.security.session-ttl-seconds@v1"))]
    pub session_ttl_seconds: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a68c9efc8514e6d2810ba449f3599c322573598d7485b7475bab8970189c0c42","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// Whether CSRF protection is enabled.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.web-ui.security.csrf-enabled@v1"))]
    pub csrf_enabled: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"application_component","ip":[60,940],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1cfdd72999194f6f1b1b6a3c59b9589107a2a36900ad5040720d2d89282896b6","st":[66,950,3],"unstructured":"yes","semantic_type_hint":"text"} */ /// Content-Security-Policy string.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f421fdcef263c0016f29ff45da526d6ec383839457968f7c4c5e828561a12d69","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// Whether the plugin can serve static assets.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.web-ui.capabilities.can-serve-static@v1"))]
    pub can_serve_static: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"application_component","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"47444075b7090b2f2fad6b7a80e5da6357feb4fd56aec3f62317d9f4b287f07a","st":[1,990,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// Whether the plugin can proxy API requests.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.web-ui.capabilities.can-proxy-api@v1"))]
    pub can_proxy_api: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8ca898c3187c7660945de02ac92507eef5e69f6b4d853d21d86c12e9a6ff9efc","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// Whether the plugin supports WebSocket.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.web-ui.capabilities.can-websocket@v1"))]
    pub can_websocket: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"application_component","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"775ebcc43401507aea4768164886eb99574c0aebc506c32aaddda3e1fc30e76e","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// Whether the plugin supports Server-Sent Events.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.web-ui.capabilities.can-sse@v1"))]
    pub can_sse: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"6725507543095d24d4a7a9337b969090e58582471bd7075591fe2904ea165d23","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// Whether hot reload is supported (false for embedded UI).
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.web-ui.capabilities.supports-hot-reload@v1"))]
    pub supports_hot_reload: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"d061851d86671392df8fbb06d3d325e6088c783dc6c91d28641ea0ad9194ea0b","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// Whether compression is supported.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.web-ui.capabilities.supports-compression@v1"))]
    pub supports_compression: bool,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_3061","chunk_sha256":"ca013824a69dab966a432e56efb73c9cbbcdc3c7faf5315f3f15aaf1d3e3b252","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":580,"context":"application_component"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"31372dbb325a199f8be425dc68621e8bb10346cfb04ac1c890567b3008db8e9d","st":[1,990,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// Whether the plugin requires root privileges.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.web-ui.capabilities.requires-root@v1"))]
    pub requires_root: bool,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_11644","chunk_sha256":"d14084204defbf7726de2ae65c235589cc5dc1262aef3a235b1e1dbe9878c6ea","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":730,"context":"application_component"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"bed4ee15e102585b1f18c125d898a5e5a1e97f1bbff4834c12a22c112466d36a","st":[3,1000,3],"unstructured":"yes","semantic_type_hint":"collection"} */ /// Supported platforms.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_a4bf287e6c75ef47a792e631_structured-v2_2062","chunk_sha256":"7637b0443f22057266dcaa5f7a559358649128ec97af884a4d0257003e929968","source_sha256":"9324021d5d88aeb4ba8f52dd225321bbc64ccc52af0270f9c1b26f1be18ed8ea","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_a4bf287e6c75ef47a792e631"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"identity_access","pii":[1440,420]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"68e720bc6591326a8a145c2e660d0858d42a445ece30e0e0df5e14406d2e600a","st":[65,1000,3],"unstructured":"yes","semantic_type_hint":"structured_record"} */ /// Immutable identity.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "sch.software.plugin.web-ui.identity@v1"))]
    pub identity: WebUiIdentity,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_501fd17bf51db5d87b4098e1_structured-v2_1437","chunk_sha256":"a234b1f065e939900ac08ffca8ae847d88d630ce32d7e0a5477145092b275fa7","source_sha256":"315eab4d8dab69940b20f818f476416be8b990eb18233a0e761b3126a53da626","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_501fd17bf51db5d87b4098e1"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":840,"context":"application_component"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"a34587fab5c47347d5e4be4d51091308b1176f1016c04cc45cbb42ecde9e3f74","st":[65,570,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Tunable configuration.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.web-ui.tunables@v1"))]
    pub tunables: WebUiTunables,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"application_component","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0108f37f3c69920ee307543e118772a511aa948938ca46e8826a8110bd8abf81","st":[35,570,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Read-only capabilities.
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
"group#1958de7a541f28423b1c7e404771a2e2c98bf4ff7a7c1843e38a015e4e67c314":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"application_component","ip":[40,960],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"1958de7a541f28423b1c7e404771a2e2c98bf4ff7a7c1843e38a015e4e67c314","st":[57,830,3],"unstructured":"yes","targets":["state#/fields/identity/field_type/object/name"]},
"group#dcf71afd51dc0556c6c60f841aeafc4faed4c155cc6b1688058e0a044a0f4afe":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_ef5e4305ff3561fbd47075af_structured-v3_0","chunk_sha256":"bcd48b154e3524f712312f9d8b37c620171d6a9aae5fd6e9727edd1a42cc98ca","source_sha256":"ad76d5f8c1e8b82d9ecf14eecb124d6ce671a2df6e3ac7d80dbd3cd7c58cc2e0","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-to-policy/3b29242c6313395278dc521426e5ed301a3a12c8/go/docs/ocm/oscal/component-definition.json","version_id":"ver_ef5e4305ff3561fbd47075af"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":600,"context":"application_component"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"dcf71afd51dc0556c6c60f841aeafc4faed4c155cc6b1688058e0a044a0f4afe","st":[76,960,1],"unstructured":"yes","targets":["state#/fields/identity/field_type/object/version"]},
"group#234d503c80a3caa6908a39bdb83cf68848877b8bced0484c9829c8c23f9e6fe1":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"application_component","ip":[20,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"234d503c80a3caa6908a39bdb83cf68848877b8bced0484c9829c8c23f9e6fe1","st":[19,790,3],"unstructured":"yes","targets":["state#/fields/identity/field_type/object/plugin_type"]},
"group#1ab81a360cb37031d5d23a2de1fc13a20b11c571c2e0dc137aaf327116573055":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"application_component","ip":[40,960],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"1ab81a360cb37031d5d23a2de1fc13a20b11c571c2e0dc137aaf327116573055","st":[57,320,3],"unstructured":"yes","targets":["state#/fields/identity/field_type/object/driver"]},
"group#eee38b9b6c05c903f081425f864b08ee0c7ce09ffb5fdc03aa5bc60b08aa246e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"application_component","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"eee38b9b6c05c903f081425f864b08ee0c7ce09ffb5fdc03aa5bc60b08aa246e","st":[1,1000,3],"unstructured":"no","targets":["state#/fields/tunables/field_type/object/enabled"]},
"group#8d6f5119846d37c4f725877323437913c6cd1675a8f09105d96b19d9d0efa8d0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"application_component","ip":[20,980],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"8d6f5119846d37c4f725877323437913c6cd1675a8f09105d96b19d9d0efa8d0","st":[3,940,3],"unstructured":"yes","targets":["state#/fields/tunables/field_type/object/cors_origins"]},
"group#979b1d8f9f5c47c11c343d228f014f875513c42bbf603f30494e90169f11d41f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"application_component","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"979b1d8f9f5c47c11c343d228f014f875513c42bbf603f30494e90169f11d41f","st":[1,1000,3],"unstructured":"no","targets":["state#/fields/tunables/field_type/object/compression"]},
"group#697ff4965759aee49c33d9f185aa1224a9d99674d640fa674d57b2ee00faf841":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"697ff4965759aee49c33d9f185aa1224a9d99674d640fa674d57b2ee00faf841","st":[17,990,3],"unstructured":"no","targets":["state#/fields/tunables/field_type/object/cache_ttl"]},
"group#fad1b3753b118d300561d2d934a0726839479db5cd421a3ade2b27114c549862":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"application_component","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"fad1b3753b118d300561d2d934a0726839479db5cd421a3ade2b27114c549862","st":[66,770,3],"unstructured":"yes","targets":["state#/fields/tunables/field_type/object/theme"]},
"group#c99e6a43967c1af37b23c9825a44c35af21a62790317c2c268b6b916b38dee05":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"application_component","ip":[50,950],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"c99e6a43967c1af37b23c9825a44c35af21a62790317c2c268b6b916b38dee05","st":[35,1000,3],"unstructured":"yes","targets":["state#/fields/tunables/field_type/object/feature_flags"]},
"group#90d8713ffa347efad0992899959e935af5e7feac8e3a70a2683cb397be4c9982":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"application_component","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"90d8713ffa347efad0992899959e935af5e7feac8e3a70a2683cb397be4c9982","st":[65,1000,3],"unstructured":"unresolved","targets":["state#/fields/tunables/field_type/object/websocket"]},
"group#946c6c477298da05c3d7957d5bf573b26540b6e69c1f0c30bf69b3a45facccba":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"application_component","ip":[20,980],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"946c6c477298da05c3d7957d5bf573b26540b6e69c1f0c30bf69b3a45facccba","st":[65,1000,3],"unstructured":"unresolved","targets":["state#/fields/tunables/field_type/object/api"]},
"group#034876bce66ce640db4344d9dba5c95163c3f930c0b608a20eedea40ce3301ef":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"application_component","ip":[30,970],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"034876bce66ce640db4344d9dba5c95163c3f930c0b608a20eedea40ce3301ef","st":[65,1000,3],"unstructured":"yes","targets":["state#/fields/tunables/field_type/object/security"]},
"group#6f0171a1cac2b0852b1b69e634a9b1dd23e65cd55905f939ef8c01b060d246c3":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"application_component","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"6f0171a1cac2b0852b1b69e634a9b1dd23e65cd55905f939ef8c01b060d246c3","st":[1,1000,3],"unstructured":"no","targets":["state#/fields/tunables/field_type/object/websocket/field_type/object/enabled"]},
"group#adda5b7308f709c0732849061d08513f7025f3aebbc080b3940634fe1bbd90d7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"application_component","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"adda5b7308f709c0732849061d08513f7025f3aebbc080b3940634fe1bbd90d7","st":[8,980,3],"unstructured":"no","targets":["state#/fields/tunables/field_type/object/websocket/field_type/object/max_connections"]},
"group#dfdabc7cd4aaca7440fe147239f85e3de64a61c91115490d9ea8e5bbbb005941":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"application_component","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"dfdabc7cd4aaca7440fe147239f85e3de64a61c91115490d9ea8e5bbbb005941","st":[17,990,3],"unstructured":"no","targets":["state#/fields/tunables/field_type/object/websocket/field_type/object/ping_interval_ms"]},
"group#d1dfc970b63e2e6d5e055a454330332de36ff572db441114a9dc8f850fd90c9c":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"application_component","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"d1dfc970b63e2e6d5e055a454330332de36ff572db441114a9dc8f850fd90c9c","st":[62,990,3],"unstructured":"no","targets":["state#/fields/tunables/field_type/object/websocket/field_type/object/message_size_limit"]},
"group#2b8d3c4408c9d81f78f827d418aec1b23914cd221d4ea424be1d2ad65e833132":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"2b8d3c4408c9d81f78f827d418aec1b23914cd221d4ea424be1d2ad65e833132","st":[36,570,3],"unstructured":"no","targets":["state#/fields/tunables/field_type/object/api/field_type/object/rate_limit_rps"]},
"group#029596e3710026349ce02e39f4489b95786697ca3efb6a476df46fc008a84605":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"application_component","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"029596e3710026349ce02e39f4489b95786697ca3efb6a476df46fc008a84605","st":[17,980,3],"unstructured":"no","targets":["state#/fields/tunables/field_type/object/api/field_type/object/timeout_ms"]},
"group#6a8f12b2827e5c88e28b76a9ed4743f4555b144e2a15609000d7857527d99359":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"application_component","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6a8f12b2827e5c88e28b76a9ed4743f4555b144e2a15609000d7857527d99359","st":[62,970,3],"unstructured":"unresolved","targets":["state#/fields/tunables/field_type/object/api/field_type/object/max_payload_bytes"]},
"group#bc28fd8d108ee589a0fced65bb6f216da74395f859c09a86fe96549d55e0f6fd":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_8353","chunk_sha256":"f6a45d4acde9ee40a5d5904054926333740ffa1bf7d681cb47d28e447aecc9c9","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":840,"context":"identity_access","decisions":{"linkable_pii":[960,2380]},"pii":[50,960]},"rubric":"field-context-v5-semantic-choice","secret":"no","semantic_role":"unresolved","source_fingerprint":"bc28fd8d108ee589a0fced65bb6f216da74395f859c09a86fe96549d55e0f6fd","st":[1,1000,3],"unstructured":"no","targets":["state#/fields/tunables/field_type/object/security/field_type/object/require_auth"]},
"group#1a8dcaa5d5d96f11299511d141a11a63d4565037d421a931e571d360bf16868b":{"direct_pii":"no","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"identity_access","decisions":{"direct_pii":[980,2280],"linkable_pii":[980,2280],"secret":[890,2230]},"ip":[10,990],"pii":[80,930]},"rubric":"field-context-v5-semantic-choice","secret":"no","semantic_role":"unresolved","source_fingerprint":"1a8dcaa5d5d96f11299511d141a11a63d4565037d421a931e571d360bf16868b","st":[17,990,3],"unstructured":"no","targets":["state#/fields/tunables/field_type/object/security/field_type/object/session_ttl_seconds"]},
"group#a68c9efc8514e6d2810ba449f3599c322573598d7485b7475bab8970189c0c42":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a68c9efc8514e6d2810ba449f3599c322573598d7485b7475bab8970189c0c42","st":[1,1000,3],"unstructured":"no","targets":["state#/fields/tunables/field_type/object/security/field_type/object/csrf_enabled"]},
"group#1cfdd72999194f6f1b1b6a3c59b9589107a2a36900ad5040720d2d89282896b6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"application_component","ip":[60,940],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1cfdd72999194f6f1b1b6a3c59b9589107a2a36900ad5040720d2d89282896b6","st":[66,950,3],"unstructured":"yes","targets":["state#/fields/tunables/field_type/object/security/field_type/object/csp_policy"]},
"group#f421fdcef263c0016f29ff45da526d6ec383839457968f7c4c5e828561a12d69":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f421fdcef263c0016f29ff45da526d6ec383839457968f7c4c5e828561a12d69","st":[1,1000,3],"unstructured":"no","targets":["state#/fields/capabilities/field_type/object/can_serve_static"]},
"group#47444075b7090b2f2fad6b7a80e5da6357feb4fd56aec3f62317d9f4b287f07a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"application_component","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"47444075b7090b2f2fad6b7a80e5da6357feb4fd56aec3f62317d9f4b287f07a","st":[1,990,3],"unstructured":"no","targets":["state#/fields/capabilities/field_type/object/can_proxy_api"]},
"group#8ca898c3187c7660945de02ac92507eef5e69f6b4d853d21d86c12e9a6ff9efc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8ca898c3187c7660945de02ac92507eef5e69f6b4d853d21d86c12e9a6ff9efc","st":[1,1000,3],"unstructured":"no","targets":["state#/fields/capabilities/field_type/object/can_websocket"]},
"group#775ebcc43401507aea4768164886eb99574c0aebc506c32aaddda3e1fc30e76e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"application_component","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"775ebcc43401507aea4768164886eb99574c0aebc506c32aaddda3e1fc30e76e","st":[1,1000,3],"unstructured":"no","targets":["state#/fields/capabilities/field_type/object/can_sse"]},
"group#6725507543095d24d4a7a9337b969090e58582471bd7075591fe2904ea165d23":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"6725507543095d24d4a7a9337b969090e58582471bd7075591fe2904ea165d23","st":[1,1000,3],"unstructured":"no","targets":["state#/fields/capabilities/field_type/object/supports_hot_reload"]},
"group#d061851d86671392df8fbb06d3d325e6088c783dc6c91d28641ea0ad9194ea0b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"d061851d86671392df8fbb06d3d325e6088c783dc6c91d28641ea0ad9194ea0b","st":[1,1000,3],"unstructured":"no","targets":["state#/fields/capabilities/field_type/object/supports_compression"]},
"group#31372dbb325a199f8be425dc68621e8bb10346cfb04ac1c890567b3008db8e9d":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_3061","chunk_sha256":"ca013824a69dab966a432e56efb73c9cbbcdc3c7faf5315f3f15aaf1d3e3b252","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":580,"context":"application_component"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"31372dbb325a199f8be425dc68621e8bb10346cfb04ac1c890567b3008db8e9d","st":[1,990,3],"unstructured":"no","targets":["state#/fields/capabilities/field_type/object/requires_root"]},
"group#bed4ee15e102585b1f18c125d898a5e5a1e97f1bbff4834c12a22c112466d36a":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_11644","chunk_sha256":"d14084204defbf7726de2ae65c235589cc5dc1262aef3a235b1e1dbe9878c6ea","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":730,"context":"application_component"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"bed4ee15e102585b1f18c125d898a5e5a1e97f1bbff4834c12a22c112466d36a","st":[3,1000,3],"unstructured":"yes","targets":["state#/fields/capabilities/field_type/object/supported_platforms"]},
"group#68e720bc6591326a8a145c2e660d0858d42a445ece30e0e0df5e14406d2e600a":{"direct_pii":"unresolved","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_a4bf287e6c75ef47a792e631_structured-v2_2062","chunk_sha256":"7637b0443f22057266dcaa5f7a559358649128ec97af884a4d0257003e929968","source_sha256":"9324021d5d88aeb4ba8f52dd225321bbc64ccc52af0270f9c1b26f1be18ed8ea","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_a4bf287e6c75ef47a792e631"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"identity_access","pii":[1440,420]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"68e720bc6591326a8a145c2e660d0858d42a445ece30e0e0df5e14406d2e600a","st":[65,1000,3],"unstructured":"yes","targets":["state#/fields/identity"]},
"group#a34587fab5c47347d5e4be4d51091308b1176f1016c04cc45cbb42ecde9e3f74":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_501fd17bf51db5d87b4098e1_structured-v2_1437","chunk_sha256":"a234b1f065e939900ac08ffca8ae847d88d630ce32d7e0a5477145092b275fa7","source_sha256":"315eab4d8dab69940b20f818f476416be8b990eb18233a0e761b3126a53da626","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_501fd17bf51db5d87b4098e1"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":840,"context":"application_component"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"a34587fab5c47347d5e4be4d51091308b1176f1016c04cc45cbb42ecde9e3f74","st":[65,570,3],"unstructured":"yes","targets":["state#/fields/tunables"]},
"group#0108f37f3c69920ee307543e118772a511aa948938ca46e8826a8110bd8abf81":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"application_component","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0108f37f3c69920ee307543e118772a511aa948938ca46e8826a8110bd8abf81","st":[35,570,3],"unstructured":"yes","targets":["state#/fields/capabilities"]},
"group#03b6baa8b3a45f273d2d4ebf6fc3f1223b1701f71f52b18924ff098e25ebea7b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_517","chunk_sha256":"7b32208caff85676dcbda8c8161fe435a91a288c74697c4eb7ede1465f853cb9","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"identity_access","pii":[1640,260]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"03b6baa8b3a45f273d2d4ebf6fc3f1223b1701f71f52b18924ff098e25ebea7b","st":[72,950,3],"unstructured":"yes","targets":["state#/fields/actor_id"]},
"group#4b8d763c3bec56e09e6add1d4d679b047e23fe79b1346450ee0fc7a91e33b1e9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"application_component","ip":[20,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"4b8d763c3bec56e09e6add1d4d679b047e23fe79b1346450ee0fc7a91e33b1e9","st":[66,690,3],"unstructured":"yes","targets":["state#/fields/capabilities/field_type/object/supported_platforms/field_type/array"]},
"group#d296620f3d12dc3c1ca44a588b0bce31ad860dc719f29f3d8ec6ac7fd6c84ad5":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"identity_access","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"d296620f3d12dc3c1ca44a588b0bce31ad860dc719f29f3d8ec6ac7fd6c84ad5","st":[47,760,3],"unstructured":"yes","targets":["state#/fields/capability_id"]},
"group#0abcd5234e7864e303633d72f6e85e9c7e92d025db49e2cfe8067c50f8a8446f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"application_component","ip":[20,990],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"0abcd5234e7864e303633d72f6e85e9c7e92d025db49e2cfe8067c50f8a8446f","st":[71,470,3],"unstructured":"yes","targets":["state#/fields/tunables/field_type/object/cors_origins/field_type/array"]},
"group#eb40f6af2fee42323fe39f464760579588a3f146e02ce1d1a0fded9db3a07021":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"eb40f6af2fee42323fe39f464760579588a3f146e02ce1d1a0fded9db3a07021","st":[1,1000,3],"unstructured":"no","targets":["state#/fields/tunables/field_type/object/feature_flags/field_type/map"]},
"group#fd539e5167434417c37ebc7cbc2623088b38fd94ca6a4926016e5bf7362eabdd":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"structural_metadata","ip":[20,980],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fd539e5167434417c37ebc7cbc2623088b38fd94ca6a4926016e5bf7362eabdd","st":[5,940,3],"unstructured":"yes","targets":["state#/fields/tunables/field_type/object/feature_flags/field_type/map/@key"]},
"group#ab2745e8583ed6f5af32b0f5c03512928e697c1f26b44c7b87cfe9dcb4c3e8fd":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"workflow_operation","ip":[30,970],"pii":[430,570]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ab2745e8583ed6f5af32b0f5c03512928e697c1f26b44c7b87cfe9dcb4c3e8fd","st":[65,1000,2],"unstructured":"yes","targets":["method_input:handle_event#/methods/handle_event/args"]},
"group#f31bb2ef851fa0537eb77df027006b451a9b607060c17e51b02565d382a25056":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"code_schema","ip":[80,930],"pii":[140,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f31bb2ef851fa0537eb77df027006b451a9b607060c17e51b02565d382a25056","st":[58,1000,2],"unstructured":"no","targets":["method_input:handle_event#/methods/handle_event/args/additionalProperties"]},
"group#a646f63e0f4d80eafa0a7a6273c5d91b06c6951f7b5866fc0187103e78c1b2f4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"workflow_operation","ip":[20,980],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"a646f63e0f4d80eafa0a7a6273c5d91b06c6951f7b5866fc0187103e78c1b2f4","st":[57,870,3],"unstructured":"yes","targets":["method_input:handle_event#/methods/handle_event/args/properties/element_id"]},
"group#1faef2cf8676f8bd4585d7a45997ddb1538781aedf92d3ce02dd1cbf9f9cf1d1":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_fd9a0b4cef798d0217e1701d_structured-v3_53","chunk_sha256":"e66f188df46a9d947583724dbbb8f717eb9414cf671a6dad2bc05fc94580971a","source_sha256":"9dabcd5445380d403372eca035563a4d76b407f59658489ad4d057d78a074e90","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/docs/content/demos/csx/baseline-reviewer/catalog-with-profile-ui.sef.json","version_id":"ver_fd9a0b4cef798d0217e1701d"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":940,"context":"workflow_operation"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"1faef2cf8676f8bd4585d7a45997ddb1538781aedf92d3ce02dd1cbf9f9cf1d1","st":[66,660,3],"unstructured":"yes","targets":["method_input:handle_event#/methods/handle_event/args/properties/event"]},
"group#4fe2fe81bd3092659b485cb9421e179f7530c1c11ad646a3c521a2b85b4fb649":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"workflow_operation","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4fe2fe81bd3092659b485cb9421e179f7530c1c11ad646a3c521a2b85b4fb649","st":[76,620,3],"unstructured":"no","targets":["method_input:handle_event#/methods/handle_event/args/properties/expected_revision"]},
"group#77022e117310cb0654abb2cacdfa4eb708c9b2cea61b6270fc86c195ee8c73ea":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"structural_metadata","ip":[40,960],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"77022e117310cb0654abb2cacdfa4eb708c9b2cea61b6270fc86c195ee8c73ea","st":[57,920,3],"unstructured":"yes","targets":["method_input:handle_event#/methods/handle_event/args/properties/spec_id"]},
"group#83f31b38cbc828ca7504e7289484636033b76e1ea317b32a9cdbb24bc875a58a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"code_schema","ip":[120,890],"pii":[180,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"83f31b38cbc828ca7504e7289484636033b76e1ea317b32a9cdbb24bc875a58a","st":[65,1000,2],"unstructured":"yes","targets":["method_result:handle_event#/methods/handle_event/returns"]},
"group#c8be8b7191f24f0b8de44d92ff1998fb7cdb577098ac33f68ce673a29b101fdc":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"code_schema","ip":[140,860],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c8be8b7191f24f0b8de44d92ff1998fb7cdb577098ac33f68ce673a29b101fdc","st":[65,900,3],"unstructured":"no","targets":["method_result:handle_event#/methods/handle_event/returns/$defs/UiSpecRecord","method_result:render_page#/methods/render_page/returns/$defs/UiSpecRecord","method_result:update_component#/methods/update_component/returns/$defs/UiSpecRecord"]},
"group#ad3bb5ce3b15fd14d72ea305e07c1bb78b3725e90b608b272055856f3460a99c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"code_schema","ip":[100,910],"pii":[140,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ad3bb5ce3b15fd14d72ea305e07c1bb78b3725e90b608b272055856f3460a99c","st":[58,1000,2],"unstructured":"no","targets":["method_result:handle_event#/methods/handle_event/returns/$defs/UiSpecRecord/additionalProperties","method_result:render_page#/methods/render_page/returns/$defs/UiSpecRecord/additionalProperties","method_result:update_component#/methods/update_component/returns/$defs/UiSpecRecord/additionalProperties"]},
"group#69a45e7c79587a73da65c713aff27b932cd8622381329a4dc1b52dcfadb5acac":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"structural_metadata","ip":[20,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"69a45e7c79587a73da65c713aff27b932cd8622381329a4dc1b52dcfadb5acac","st":[26,990,3],"unstructured":"yes","targets":["method_result:handle_event#/methods/handle_event/returns/$defs/UiSpecRecord/properties/catalog_hash","method_result:render_page#/methods/render_page/returns/$defs/UiSpecRecord/properties/catalog_hash","method_result:update_component#/methods/update_component/returns/$defs/UiSpecRecord/properties/catalog_hash"]},
"group#8998fc4640bfd47bdd6907598d8c39d935828a211888e7c74b56624976e77be6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"structural_metadata","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"8998fc4640bfd47bdd6907598d8c39d935828a211888e7c74b56624976e77be6","st":[68,940,3],"unstructured":"no","targets":["method_result:handle_event#/methods/handle_event/returns/$defs/UiSpecRecord/properties/created_at","method_result:render_page#/methods/render_page/returns/$defs/UiSpecRecord/properties/created_at","method_result:update_component#/methods/update_component/returns/$defs/UiSpecRecord/properties/created_at"]},
"group#e54750a8a0021dbaefffb7930be58aac34befdf5a8f9f2d280bd2863fc162263":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_17","chunk_sha256":"bbe4a7bb9b405dc466cb0ac8d3a7ed8f81a093fa42b862d6b9b7be754b29083b","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"e54750a8a0021dbaefffb7930be58aac34befdf5a8f9f2d280bd2863fc162263","st":[57,900,3],"unstructured":"yes","targets":["method_result:handle_event#/methods/handle_event/returns/$defs/UiSpecRecord/properties/id","method_result:render_page#/methods/render_page/returns/$defs/UiSpecRecord/properties/id","method_result:update_component#/methods/update_component/returns/$defs/UiSpecRecord/properties/id"]},
"group#afdcb1295b34f23180802fb2387f4b430f3db6aa6848092b99b2e9a9cdabdb81":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"structural_metadata","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"afdcb1295b34f23180802fb2387f4b430f3db6aa6848092b99b2e9a9cdabdb81","st":[76,940,3],"unstructured":"no","targets":["method_result:handle_event#/methods/handle_event/returns/$defs/UiSpecRecord/properties/revision","method_result:render_page#/methods/render_page/returns/$defs/UiSpecRecord/properties/revision","method_result:update_component#/methods/update_component/returns/$defs/UiSpecRecord/properties/revision"]},
"group#1aa9486abda21690a808e3ae3894c100741255e8749dbd7e41d75d4eafa4276e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":280,"context":"application_component","ip":[250,760],"pii":[250,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1aa9486abda21690a808e3ae3894c100741255e8749dbd7e41d75d4eafa4276e","st":[6,480,3],"unstructured":"yes","targets":["method_result:handle_event#/methods/handle_event/returns/$defs/UiSpecRecord/properties/spec","method_result:render_page#/methods/render_page/returns/$defs/UiSpecRecord/properties/spec","method_result:update_component#/methods/update_component/returns/$defs/UiSpecRecord/properties/spec"]},
"group#527f3b5099187645ac10fa02ef2eee370f239dc5892695b30c7eb381d30fd38a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"structural_metadata","ip":[40,970],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"527f3b5099187645ac10fa02ef2eee370f239dc5892695b30c7eb381d30fd38a","st":[3,1000,3],"unstructured":"yes","targets":["method_result:handle_event#/methods/handle_event/returns/$defs/UiSpecRecord/properties/tags","method_result:render_page#/methods/render_page/returns/$defs/UiSpecRecord/properties/tags","method_result:update_component#/methods/update_component/returns/$defs/UiSpecRecord/properties/tags"]},
"group#05a37fb54eb5c9162ca3d8fa447b2e0ae1171a6cc9a9c3dcb94f2b2f594a2c82":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"structural_metadata","ip":[40,970],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"05a37fb54eb5c9162ca3d8fa447b2e0ae1171a6cc9a9c3dcb94f2b2f594a2c82","st":[66,980,3],"unstructured":"yes","targets":["method_result:handle_event#/methods/handle_event/returns/$defs/UiSpecRecord/properties/tags/items","method_result:render_page#/methods/render_page/returns/$defs/UiSpecRecord/properties/tags/items","method_result:update_component#/methods/update_component/returns/$defs/UiSpecRecord/properties/tags/items"]},
"group#f8eef9631e04de8c67bf0f6bc0f5a2944363b38bf3e0db1db01f0eb654b18d91":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_8a7c1cd4af7964e33b9b6e46_structured-v3_19","chunk_sha256":"73581eb23297a61bca0235e52fd6289a64e746bec0b4e822ac99b4aa7faf516d","source_sha256":"5b8f6f9b8117bb42ad8466d11d1695f0be9cc31350c2a3aea770614d96d70d3f","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_mapping_schema.json","version_id":"ver_8a7c1cd4af7964e33b9b6e46"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":770,"context":"structural_metadata"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"f8eef9631e04de8c67bf0f6bc0f5a2944363b38bf3e0db1db01f0eb654b18d91","st":[68,930,3],"unstructured":"no","targets":["method_result:handle_event#/methods/handle_event/returns/$defs/UiSpecRecord/properties/updated_at","method_result:render_page#/methods/render_page/returns/$defs/UiSpecRecord/properties/updated_at","method_result:update_component#/methods/update_component/returns/$defs/UiSpecRecord/properties/updated_at"]},
"group#ec16bdb3199c5be8cd7ce2453fd867034c5d18d77ca9103292c7e01f2ef03aa0":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"code_schema","ip":[40,970],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ec16bdb3199c5be8cd7ce2453fd867034c5d18d77ca9103292c7e01f2ef03aa0","st":[58,1000,2],"unstructured":"no","targets":["method_result:handle_event#/methods/handle_event/returns/additionalProperties"]},
"group#fc204ba976636bde8e59b923c44b1ef1225c122212af6464ad038235af9294a2":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_154","chunk_sha256":"a086fd564d4dca09ea67a3b479b724433004764ea5e0c04316792d3a8c8e03e4","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":920,"context":"workflow_operation"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"action","source_fingerprint":"fc204ba976636bde8e59b923c44b1ef1225c122212af6464ad038235af9294a2","st":[66,770,3],"unstructured":"yes","targets":["method_result:handle_event#/methods/handle_event/returns/properties/action"]},
"group#35da53051244db8b71498661ceeb9f44fa33ead4f6153b334b8bd2617eebcbae":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"structural_metadata","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"35da53051244db8b71498661ceeb9f44fa33ead4f6153b334b8bd2617eebcbae","st":[76,710,3],"unstructured":"no","targets":["method_result:handle_event#/methods/handle_event/returns/properties/document_revision"]},
"group#04f91f1f89a283f7c7de5a67af1d2ac648f87a7993ebfbc67862a5942be5828a":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"workflow_operation","ip":[10,990],"pii":[240,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"04f91f1f89a283f7c7de5a67af1d2ac648f87a7993ebfbc67862a5942be5828a","st":[66,460,3],"unstructured":"yes","targets":["method_result:handle_event#/methods/handle_event/returns/properties/event"]},
"group#f97f48e78517c8885b3ad2cb06e39460aa14c3e3baff42b4a0a654bd8ce430da":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"workflow_operation","ip":[120,880],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f97f48e78517c8885b3ad2cb06e39460aa14c3e3baff42b4a0a654bd8ce430da","st":[59,520,3],"unstructured":"unresolved","targets":["method_result:handle_event#/methods/handle_event/returns/properties/spec"]},
"group#097a697c4994b0fe3d392e176b00c71b00940bf0c522066bb191c6c30a5f3346":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"structural_metadata","ip":[60,950],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"097a697c4994b0fe3d392e176b00c71b00940bf0c522066bb191c6c30a5f3346","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:render_page#/methods/render_page/args"]},
"group#af766d916c3601930bacb951eba693ba563385fcf9a2bbcfaa49daf48075c229":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"code_schema","ip":[20,980],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"af766d916c3601930bacb951eba693ba563385fcf9a2bbcfaa49daf48075c229","st":[58,1000,2],"unstructured":"no","targets":["method_input:render_page#/methods/render_page/args/additionalProperties"]},
"group#91ff7e08df9e0dfc00d40180f43d7930ca3e9b36c427c3962d9b77be1b36a9e3":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"structural_metadata","ip":[30,970],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"91ff7e08df9e0dfc00d40180f43d7930ca3e9b36c427c3962d9b77be1b36a9e3","st":[57,940,3],"unstructured":"yes","targets":["method_input:render_page#/methods/render_page/args/properties/spec_id"]},
"group#7fa67497205792fe7c8a011080807ed2d978d529cddc57350d618c30a7099e82":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"structural_metadata","ip":[80,930],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7fa67497205792fe7c8a011080807ed2d978d529cddc57350d618c30a7099e82","st":[65,1000,2],"unstructured":"no","targets":["method_result:render_page#/methods/render_page/returns"]},
"group#04e0847a241d5cb2bc44730dee91a297086d907d41e15d6c6db38d51cf0b3dc7":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"code_schema","ip":[20,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"04e0847a241d5cb2bc44730dee91a297086d907d41e15d6c6db38d51cf0b3dc7","st":[58,1000,2],"unstructured":"no","targets":["method_result:render_page#/methods/render_page/returns/additionalProperties"]},
"group#581b76ea13ea52ec91c5ca877bfc940f33a18f46f855f204b660d4f4cd72e4eb":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"581b76ea13ea52ec91c5ca877bfc940f33a18f46f855f204b660d4f4cd72e4eb","st":[1,1000,3],"unstructured":"no","targets":["method_result:render_page#/methods/render_page/returns/properties/render_admitted"]},
"group#ff37f88ee5711b5a8708269e32fc7cb084be42061000eecfb4c2546e58317bc8":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"application_component","ip":[130,870],"pii":[130,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ff37f88ee5711b5a8708269e32fc7cb084be42061000eecfb4c2546e58317bc8","st":[65,520,3],"unstructured":"no","targets":["method_result:render_page#/methods/render_page/returns/properties/spec"]},
"group#6b900a3670fac281883a468e05d83eefe643b11a6837e0be01050c56ffd20824":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"structural_metadata","ip":[70,940],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6b900a3670fac281883a468e05d83eefe643b11a6837e0be01050c56ffd20824","st":[59,1000,2],"unstructured":"unresolved","targets":["method_result:render_page#/methods/render_page/returns/properties/spec/anyOf/0"]},
"group#0b19d5c2e75a054d99ccae4b54e7c41fb45bf5f1518bc085e057b4a2665b6713":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"structural_metadata","ip":[20,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0b19d5c2e75a054d99ccae4b54e7c41fb45bf5f1518bc085e057b4a2665b6713","st":[40,1000,2],"unstructured":"no","targets":["method_result:render_page#/methods/render_page/returns/properties/spec/anyOf/1"]},
"group#9dbf948861147029be6e4c6c84d083c69b2fd8e7e95f59c81fb6d77375767f94":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"structural_metadata","ip":[90,910],"pii":[230,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9dbf948861147029be6e4c6c84d083c69b2fd8e7e95f59c81fb6d77375767f94","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:update_component#/methods/update_component/args"]},
"group#4b11b718329d048542c9d0670e6e728387e7309def08b5d0854fc12f102f3ef2":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"structural_metadata","ip":[30,970],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4b11b718329d048542c9d0670e6e728387e7309def08b5d0854fc12f102f3ef2","st":[58,1000,2],"unstructured":"no","targets":["method_input:update_component#/methods/update_component/args/additionalProperties"]},
"group#33014b66e46b410411305be1edad559e4c3f65c120463bc1d742138d52a13635":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"application_component","ip":[30,970],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"33014b66e46b410411305be1edad559e4c3f65c120463bc1d742138d52a13635","st":[57,930,3],"unstructured":"yes","targets":["method_input:update_component#/methods/update_component/args/properties/element_id"]},
"group#25710264c38907f92827d9a1c0d1860bdd342d2248cf04ddff3d0a0ed10dd61a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"structural_metadata","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"25710264c38907f92827d9a1c0d1860bdd342d2248cf04ddff3d0a0ed10dd61a","st":[76,860,3],"unstructured":"no","targets":["method_input:update_component#/methods/update_component/args/properties/expected_revision"]},
"group#0cb585f8da980bc13960158458081f4c8aeda1cd25e6b3e2d71c233d9f8ab17a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"application_component","ip":[180,830],"pii":[450,550]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0cb585f8da980bc13960158458081f4c8aeda1cd25e6b3e2d71c233d9f8ab17a","st":[6,460,3],"unstructured":"yes","targets":["method_input:update_component#/methods/update_component/args/properties/properties"]},
"group#17b2fbeee6c6ffc589a45f5ec302a816ca222a0ead20513474162155481fafff":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"structural_metadata","ip":[20,980],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"17b2fbeee6c6ffc589a45f5ec302a816ca222a0ead20513474162155481fafff","st":[57,940,3],"unstructured":"yes","targets":["method_input:update_component#/methods/update_component/args/properties/spec_id"]},
"group#28d6a77d7cb58314cc4d26512375ff9b0f36782f222758edb4c8b799ca880a62":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"structural_metadata","ip":[90,920],"pii":[210,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"28d6a77d7cb58314cc4d26512375ff9b0f36782f222758edb4c8b799ca880a62","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:update_component#/methods/update_component/returns"]},
"group#38a8746b588dd632d182ba25349c2aff32f2059a2cc27257d27660c5ce8d4be7":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"code_schema","ip":[40,960],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"38a8746b588dd632d182ba25349c2aff32f2059a2cc27257d27660c5ce8d4be7","st":[58,1000,2],"unstructured":"no","targets":["method_result:update_component#/methods/update_component/returns/additionalProperties"]},
"group#1cf718147efecb7ce5141fb25cc9fede373e54f56d43ad1596662c77b4476b96":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"structural_metadata","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1cf718147efecb7ce5141fb25cc9fede373e54f56d43ad1596662c77b4476b96","st":[76,890,3],"unstructured":"no","targets":["method_result:update_component#/methods/update_component/returns/properties/document_revision"]},
"group#222de8f241385ad4df86dbcd3e41012736a7f919bdd2ec8cabb913b044f719d3":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"application_component","ip":[160,850],"pii":[220,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"222de8f241385ad4df86dbcd3e41012736a7f919bdd2ec8cabb913b044f719d3","st":[65,560,3],"unstructured":"yes","targets":["method_result:update_component#/methods/update_component/returns/properties/spec"]}
}"####,
    }
}
// End source-owned Jev field context.
