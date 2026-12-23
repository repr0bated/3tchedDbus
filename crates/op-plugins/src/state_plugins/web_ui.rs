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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"d9c1e3f4b25ec8ab639e887b6301fc733c06cb5ff2f2118a9f74710fc671dde8","unstructured":"yes"} */ /// Plugin name (immutable).
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.web-ui.identity.name@v1"))]
    pub name: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_ef5e4305ff3561fbd47075af_structured-v3_0","chunk_sha256":"bcd48b154e3524f712312f9d8b37c620171d6a9aae5fd6e9727edd1a42cc98ca","source_sha256":"ad76d5f8c1e8b82d9ecf14eecb124d6ce671a2df6e3ac7d80dbd3cd7c58cc2e0","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-to-policy/3b29242c6313395278dc521426e5ed301a3a12c8/go/docs/ocm/oscal/component-definition.json","version_id":"ver_ef5e4305ff3561fbd47075af"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"4c2399e628c29cfd068d6a55ae286dd4c621812b3d3439f3cd98f80ea281c348","unstructured":"yes"} */ /// Semantic version.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.web-ui.identity.version@v1"))]
    pub version: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1cc7fdf998642a9a7a7a0b0e220ed1f310fc775643e7d8e18ff5fd12e629fd4b","unstructured":"yes"} */ /// Plugin classification.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.web-ui.identity.plugin-type@v1"))]
    pub plugin_type: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"6844260e272f756604f6924fa8b130ac6314924b44cc91cbcd9ea20d486e5b6a","unstructured":"yes"} */ /// Asset serving driver.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"cc0c30b878091358ad9101d3bccec541dcac7502eae218e01095c489d51dd992","unstructured":"no"} */ /// Whether UI serving is enabled.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.web-ui.tunables.enabled@v1"))]
    pub enabled: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"60ba37319184655a5af9241c19b2f5a4e0658c9042c2afc4f6dc7cef66a1a075","unstructured":"yes"} */ /// CORS allowed origins.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.web-ui.tunables.cors-origins@v1"))]
    pub cors_origins: Vec<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f48b712cbdfd443d09249431acd517a05e580fa9fdac28c3aeefbcc1ce0eddfa","unstructured":"no"} */ /// Enable gzip/brotli compression.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.web-ui.tunables.compression@v1"))]
    pub compression: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"b55734016eb3bf10f11f212241f6d173dbbf93c4b8c3e9f40d950feec3b6376b","unstructured":"no"} */ /// Cache TTL for static assets (seconds).
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.web-ui.tunables.cache-ttl@v1"))]
    pub cache_ttl: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"dbf65bb6495c97ba6b3cf546c22beb89b6020c664c82bf96ebadc14cb0b96d71","unstructured":"yes"} */ /// UI theme preference.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.web-ui.tunables.theme@v1"))]
    pub theme: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"371bc52f055f8742b061e52bc79d3e9e92ed549a13f7877b39da1296d1fc6092","unstructured":"yes"} */ /// Feature flags for progressive rollout.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.web-ui.tunables.feature-flags@v1"))]
    pub feature_flags: HashMap<String, bool>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1deb6c93592e1bc9beb6e7deec3bb553cdfb6c6053f463414d08dfdf148e8c47","unstructured":"unresolved"} */ /// WebSocket configuration.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.web-ui.tunables.websocket@v1"))]
    pub websocket: WebSocketConfig,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"41d3bfa2326be9ab3d8be451ac2b8da0c4714a02807c4e35405a95552e4450fc","unstructured":"unresolved"} */ /// API configuration.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.web-ui.tunables.api@v1"))]
    pub api: ApiConfig,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8591d109659b0de544a54f6b3d12be87183085906ee172d129434bcdc88a2ca7","unstructured":"yes"} */ /// Security configuration.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"975b1ff1c2c326356e55884ca801a1f9447769ce3cec63f1cc8336d1ba3cfd48","unstructured":"no"} */ /// Whether WebSocket is enabled.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.web-ui.websocket.enabled@v1"))]
    pub enabled: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"4c75e10f5f6c15d692e5b8745073ae2cc460a15e20355ab4bd2663b2f7a48a84","unstructured":"no"} */ /// Maximum concurrent WebSocket connections.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.web-ui.websocket.max-connections@v1"))]
    pub max_connections: u32,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"eb7cce6be7501997389ef42ed02e1ca93154307e7a5fa2c1055b11349805ef0d","unstructured":"no"} */ /// Ping interval in milliseconds.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.web-ui.websocket.ping-interval-ms@v1"))]
    pub ping_interval_ms: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"1086a9e5dd204ac752b0f097e57b8fd03613e61aa81d4828bcb8123f5f6a123d","unstructured":"no"} */ /// Maximum inbound message size in bytes.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"8aaac81527d08c52f37dfd0b7dc847bd52e96b1a25cbf90bdca03253632b100f","unstructured":"no"} */ /// Rate limit in requests per second.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.web-ui.api.rate-limit-rps@v1"))]
    pub rate_limit_rps: u32,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"982eb5521fbf7bbbdc025bfa3f0631db87df95ca5e29428a397602bc8764be79","unstructured":"no"} */ /// Request timeout in milliseconds.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.web-ui.api.timeout-ms@v1"))]
    pub timeout_ms: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0ef2d09126cf4802a53559f8c7ca05f67112d56aab834e32ec99301b4766c8b8","unstructured":"unresolved"} */ /// Maximum request payload size in bytes.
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
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_8353","chunk_sha256":"f6a45d4acde9ee40a5d5904054926333740ffa1bf7d681cb47d28e447aecc9c9","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"008447af386a95184b3fc85bbefe47329af226e5ab8bc8dc7caa1852782ffcfe","unstructured":"no"} */ /// Whether authentication is required.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.web-ui.security.require-auth@v1"))]
    pub require_auth: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e482e62885428068a19640c8e51ef4d2ae150219a1252077d1aee94fd93a0199","unstructured":"no"} */ /// Session TTL in seconds.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.web-ui.security.session-ttl-seconds@v1"))]
    pub session_ttl_seconds: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"868a7652b11234000a131d8f328b0a8819e0ad687ecfb74b3b70bc16b6722796","unstructured":"no"} */ /// Whether CSRF protection is enabled.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.web-ui.security.csrf-enabled@v1"))]
    pub csrf_enabled: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e97304b06caf44888d6e878e086cc9f4fc1de1fd4981d29eca5c789ad13b7ee0","unstructured":"yes"} */ /// Content-Security-Policy string.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e23977b4b1b08ee1f1aad9759c4f2222baeba5825e6c2cea4aaf52d6aa1961cf","unstructured":"no"} */ /// Whether the plugin can serve static assets.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.web-ui.capabilities.can-serve-static@v1"))]
    pub can_serve_static: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"719d5a638dcbdd0c7633aa09d26b8eef49aa67ed7f233b99e7fa8a438ed5802c","unstructured":"no"} */ /// Whether the plugin can proxy API requests.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.web-ui.capabilities.can-proxy-api@v1"))]
    pub can_proxy_api: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bcd3a68c49aee04eed4693c791c1af6f23d416ee2e8563bcdd0ee4f32ec50d86","unstructured":"no"} */ /// Whether the plugin supports WebSocket.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.web-ui.capabilities.can-websocket@v1"))]
    pub can_websocket: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8dffb46458dd5de8d9054021673898bbf92078474065bea8645575bf165367f7","unstructured":"no"} */ /// Whether the plugin supports Server-Sent Events.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.web-ui.capabilities.can-sse@v1"))]
    pub can_sse: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"2f7b55f0510904830ba41a724746b1c6cb8e98adf0610e35989bb01717bb24ef","unstructured":"no"} */ /// Whether hot reload is supported (false for embedded UI).
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.web-ui.capabilities.supports-hot-reload@v1"))]
    pub supports_hot_reload: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"85f8b81e44e2f059cb11bf8b179a77840a2b8155940a1967d65035cffa2330cb","unstructured":"no"} */ /// Whether compression is supported.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.web-ui.capabilities.supports-compression@v1"))]
    pub supports_compression: bool,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_3061","chunk_sha256":"ca013824a69dab966a432e56efb73c9cbbcdc3c7faf5315f3f15aaf1d3e3b252","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"2901870df2ea38c8d87132cea182c3840fcd8ac248532ac33d4a5ba4a103fb8c","unstructured":"no"} */ /// Whether the plugin requires root privileges.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.web-ui.capabilities.requires-root@v1"))]
    pub requires_root: bool,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_11644","chunk_sha256":"d14084204defbf7726de2ae65c235589cc5dc1262aef3a235b1e1dbe9878c6ea","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"8d781a219ec20b48eb1674a774e7303afa0dd524663693bd23b402b77721c6f3","unstructured":"yes"} */ /// Supported platforms.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_a4bf287e6c75ef47a792e631_structured-v2_2062","chunk_sha256":"7637b0443f22057266dcaa5f7a559358649128ec97af884a4d0257003e929968","source_sha256":"9324021d5d88aeb4ba8f52dd225321bbc64ccc52af0270f9c1b26f1be18ed8ea","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_a4bf287e6c75ef47a792e631"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"7a446ba1017e2c9e5741b48173b979c0e5355afde4541f42b3c6772196472271","unstructured":"yes"} */ /// Immutable identity.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "sch.software.plugin.web-ui.identity@v1"))]
    pub identity: WebUiIdentity,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_501fd17bf51db5d87b4098e1_structured-v2_1437","chunk_sha256":"a234b1f065e939900ac08ffca8ae847d88d630ce32d7e0a5477145092b275fa7","source_sha256":"315eab4d8dab69940b20f818f476416be8b990eb18233a0e761b3126a53da626","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_501fd17bf51db5d87b4098e1"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"1e50dd30ec1bf65d776668ed1b1cb87a8d48cff981fc178fae0876fa7056c35c","unstructured":"yes"} */ /// Tunable configuration.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.web-ui.tunables@v1"))]
    pub tunables: WebUiTunables,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0b769f5e3bc3e0c73342ebf8f697a1620f695bbbf941e5bac778fbf414d40fde","unstructured":"yes"} */ /// Read-only capabilities.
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
"group#d9c1e3f4b25ec8ab639e887b6301fc733c06cb5ff2f2118a9f74710fc671dde8":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"d9c1e3f4b25ec8ab639e887b6301fc733c06cb5ff2f2118a9f74710fc671dde8","unstructured":"yes","targets":["state#/fields/identity/field_type/object/name"]},
"group#4c2399e628c29cfd068d6a55ae286dd4c621812b3d3439f3cd98f80ea281c348":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_ef5e4305ff3561fbd47075af_structured-v3_0","chunk_sha256":"bcd48b154e3524f712312f9d8b37c620171d6a9aae5fd6e9727edd1a42cc98ca","source_sha256":"ad76d5f8c1e8b82d9ecf14eecb124d6ce671a2df6e3ac7d80dbd3cd7c58cc2e0","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-to-policy/3b29242c6313395278dc521426e5ed301a3a12c8/go/docs/ocm/oscal/component-definition.json","version_id":"ver_ef5e4305ff3561fbd47075af"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"4c2399e628c29cfd068d6a55ae286dd4c621812b3d3439f3cd98f80ea281c348","unstructured":"yes","targets":["state#/fields/identity/field_type/object/version"]},
"group#1cc7fdf998642a9a7a7a0b0e220ed1f310fc775643e7d8e18ff5fd12e629fd4b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1cc7fdf998642a9a7a7a0b0e220ed1f310fc775643e7d8e18ff5fd12e629fd4b","unstructured":"yes","targets":["state#/fields/identity/field_type/object/plugin_type"]},
"group#6844260e272f756604f6924fa8b130ac6314924b44cc91cbcd9ea20d486e5b6a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"6844260e272f756604f6924fa8b130ac6314924b44cc91cbcd9ea20d486e5b6a","unstructured":"yes","targets":["state#/fields/identity/field_type/object/driver"]},
"group#cc0c30b878091358ad9101d3bccec541dcac7502eae218e01095c489d51dd992":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"cc0c30b878091358ad9101d3bccec541dcac7502eae218e01095c489d51dd992","unstructured":"no","targets":["state#/fields/tunables/field_type/object/enabled"]},
"group#60ba37319184655a5af9241c19b2f5a4e0658c9042c2afc4f6dc7cef66a1a075":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"60ba37319184655a5af9241c19b2f5a4e0658c9042c2afc4f6dc7cef66a1a075","unstructured":"yes","targets":["state#/fields/tunables/field_type/object/cors_origins"]},
"group#f48b712cbdfd443d09249431acd517a05e580fa9fdac28c3aeefbcc1ce0eddfa":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f48b712cbdfd443d09249431acd517a05e580fa9fdac28c3aeefbcc1ce0eddfa","unstructured":"no","targets":["state#/fields/tunables/field_type/object/compression"]},
"group#b55734016eb3bf10f11f212241f6d173dbbf93c4b8c3e9f40d950feec3b6376b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"b55734016eb3bf10f11f212241f6d173dbbf93c4b8c3e9f40d950feec3b6376b","unstructured":"no","targets":["state#/fields/tunables/field_type/object/cache_ttl"]},
"group#dbf65bb6495c97ba6b3cf546c22beb89b6020c664c82bf96ebadc14cb0b96d71":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"dbf65bb6495c97ba6b3cf546c22beb89b6020c664c82bf96ebadc14cb0b96d71","unstructured":"yes","targets":["state#/fields/tunables/field_type/object/theme"]},
"group#371bc52f055f8742b061e52bc79d3e9e92ed549a13f7877b39da1296d1fc6092":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"371bc52f055f8742b061e52bc79d3e9e92ed549a13f7877b39da1296d1fc6092","unstructured":"yes","targets":["state#/fields/tunables/field_type/object/feature_flags"]},
"group#1deb6c93592e1bc9beb6e7deec3bb553cdfb6c6053f463414d08dfdf148e8c47":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1deb6c93592e1bc9beb6e7deec3bb553cdfb6c6053f463414d08dfdf148e8c47","unstructured":"unresolved","targets":["state#/fields/tunables/field_type/object/websocket"]},
"group#41d3bfa2326be9ab3d8be451ac2b8da0c4714a02807c4e35405a95552e4450fc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"41d3bfa2326be9ab3d8be451ac2b8da0c4714a02807c4e35405a95552e4450fc","unstructured":"unresolved","targets":["state#/fields/tunables/field_type/object/api"]},
"group#8591d109659b0de544a54f6b3d12be87183085906ee172d129434bcdc88a2ca7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8591d109659b0de544a54f6b3d12be87183085906ee172d129434bcdc88a2ca7","unstructured":"yes","targets":["state#/fields/tunables/field_type/object/security"]},
"group#975b1ff1c2c326356e55884ca801a1f9447769ce3cec63f1cc8336d1ba3cfd48":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"975b1ff1c2c326356e55884ca801a1f9447769ce3cec63f1cc8336d1ba3cfd48","unstructured":"no","targets":["state#/fields/tunables/field_type/object/websocket/field_type/object/enabled"]},
"group#4c75e10f5f6c15d692e5b8745073ae2cc460a15e20355ab4bd2663b2f7a48a84":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"4c75e10f5f6c15d692e5b8745073ae2cc460a15e20355ab4bd2663b2f7a48a84","unstructured":"no","targets":["state#/fields/tunables/field_type/object/websocket/field_type/object/max_connections"]},
"group#eb7cce6be7501997389ef42ed02e1ca93154307e7a5fa2c1055b11349805ef0d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"eb7cce6be7501997389ef42ed02e1ca93154307e7a5fa2c1055b11349805ef0d","unstructured":"no","targets":["state#/fields/tunables/field_type/object/websocket/field_type/object/ping_interval_ms"]},
"group#1086a9e5dd204ac752b0f097e57b8fd03613e61aa81d4828bcb8123f5f6a123d":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"1086a9e5dd204ac752b0f097e57b8fd03613e61aa81d4828bcb8123f5f6a123d","unstructured":"no","targets":["state#/fields/tunables/field_type/object/websocket/field_type/object/message_size_limit"]},
"group#8aaac81527d08c52f37dfd0b7dc847bd52e96b1a25cbf90bdca03253632b100f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"8aaac81527d08c52f37dfd0b7dc847bd52e96b1a25cbf90bdca03253632b100f","unstructured":"no","targets":["state#/fields/tunables/field_type/object/api/field_type/object/rate_limit_rps"]},
"group#982eb5521fbf7bbbdc025bfa3f0631db87df95ca5e29428a397602bc8764be79":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"982eb5521fbf7bbbdc025bfa3f0631db87df95ca5e29428a397602bc8764be79","unstructured":"no","targets":["state#/fields/tunables/field_type/object/api/field_type/object/timeout_ms"]},
"group#0ef2d09126cf4802a53559f8c7ca05f67112d56aab834e32ec99301b4766c8b8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0ef2d09126cf4802a53559f8c7ca05f67112d56aab834e32ec99301b4766c8b8","unstructured":"unresolved","targets":["state#/fields/tunables/field_type/object/api/field_type/object/max_payload_bytes"]},
"group#008447af386a95184b3fc85bbefe47329af226e5ab8bc8dc7caa1852782ffcfe":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_8353","chunk_sha256":"f6a45d4acde9ee40a5d5904054926333740ffa1bf7d681cb47d28e447aecc9c9","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"008447af386a95184b3fc85bbefe47329af226e5ab8bc8dc7caa1852782ffcfe","unstructured":"no","targets":["state#/fields/tunables/field_type/object/security/field_type/object/require_auth"]},
"group#e482e62885428068a19640c8e51ef4d2ae150219a1252077d1aee94fd93a0199":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e482e62885428068a19640c8e51ef4d2ae150219a1252077d1aee94fd93a0199","unstructured":"no","targets":["state#/fields/tunables/field_type/object/security/field_type/object/session_ttl_seconds"]},
"group#868a7652b11234000a131d8f328b0a8819e0ad687ecfb74b3b70bc16b6722796":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"868a7652b11234000a131d8f328b0a8819e0ad687ecfb74b3b70bc16b6722796","unstructured":"no","targets":["state#/fields/tunables/field_type/object/security/field_type/object/csrf_enabled"]},
"group#e97304b06caf44888d6e878e086cc9f4fc1de1fd4981d29eca5c789ad13b7ee0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e97304b06caf44888d6e878e086cc9f4fc1de1fd4981d29eca5c789ad13b7ee0","unstructured":"yes","targets":["state#/fields/tunables/field_type/object/security/field_type/object/csp_policy"]},
"group#e23977b4b1b08ee1f1aad9759c4f2222baeba5825e6c2cea4aaf52d6aa1961cf":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e23977b4b1b08ee1f1aad9759c4f2222baeba5825e6c2cea4aaf52d6aa1961cf","unstructured":"no","targets":["state#/fields/capabilities/field_type/object/can_serve_static"]},
"group#719d5a638dcbdd0c7633aa09d26b8eef49aa67ed7f233b99e7fa8a438ed5802c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"719d5a638dcbdd0c7633aa09d26b8eef49aa67ed7f233b99e7fa8a438ed5802c","unstructured":"no","targets":["state#/fields/capabilities/field_type/object/can_proxy_api"]},
"group#bcd3a68c49aee04eed4693c791c1af6f23d416ee2e8563bcdd0ee4f32ec50d86":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bcd3a68c49aee04eed4693c791c1af6f23d416ee2e8563bcdd0ee4f32ec50d86","unstructured":"no","targets":["state#/fields/capabilities/field_type/object/can_websocket"]},
"group#8dffb46458dd5de8d9054021673898bbf92078474065bea8645575bf165367f7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8dffb46458dd5de8d9054021673898bbf92078474065bea8645575bf165367f7","unstructured":"no","targets":["state#/fields/capabilities/field_type/object/can_sse"]},
"group#2f7b55f0510904830ba41a724746b1c6cb8e98adf0610e35989bb01717bb24ef":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"2f7b55f0510904830ba41a724746b1c6cb8e98adf0610e35989bb01717bb24ef","unstructured":"no","targets":["state#/fields/capabilities/field_type/object/supports_hot_reload"]},
"group#85f8b81e44e2f059cb11bf8b179a77840a2b8155940a1967d65035cffa2330cb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"85f8b81e44e2f059cb11bf8b179a77840a2b8155940a1967d65035cffa2330cb","unstructured":"no","targets":["state#/fields/capabilities/field_type/object/supports_compression"]},
"group#2901870df2ea38c8d87132cea182c3840fcd8ac248532ac33d4a5ba4a103fb8c":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_3061","chunk_sha256":"ca013824a69dab966a432e56efb73c9cbbcdc3c7faf5315f3f15aaf1d3e3b252","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"2901870df2ea38c8d87132cea182c3840fcd8ac248532ac33d4a5ba4a103fb8c","unstructured":"no","targets":["state#/fields/capabilities/field_type/object/requires_root"]},
"group#8d781a219ec20b48eb1674a774e7303afa0dd524663693bd23b402b77721c6f3":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_11644","chunk_sha256":"d14084204defbf7726de2ae65c235589cc5dc1262aef3a235b1e1dbe9878c6ea","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"8d781a219ec20b48eb1674a774e7303afa0dd524663693bd23b402b77721c6f3","unstructured":"yes","targets":["state#/fields/capabilities/field_type/object/supported_platforms"]},
"group#7a446ba1017e2c9e5741b48173b979c0e5355afde4541f42b3c6772196472271":{"direct_pii":"unresolved","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_a4bf287e6c75ef47a792e631_structured-v2_2062","chunk_sha256":"7637b0443f22057266dcaa5f7a559358649128ec97af884a4d0257003e929968","source_sha256":"9324021d5d88aeb4ba8f52dd225321bbc64ccc52af0270f9c1b26f1be18ed8ea","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_a4bf287e6c75ef47a792e631"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"7a446ba1017e2c9e5741b48173b979c0e5355afde4541f42b3c6772196472271","unstructured":"yes","targets":["state#/fields/identity"]},
"group#1e50dd30ec1bf65d776668ed1b1cb87a8d48cff981fc178fae0876fa7056c35c":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_501fd17bf51db5d87b4098e1_structured-v2_1437","chunk_sha256":"a234b1f065e939900ac08ffca8ae847d88d630ce32d7e0a5477145092b275fa7","source_sha256":"315eab4d8dab69940b20f818f476416be8b990eb18233a0e761b3126a53da626","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_501fd17bf51db5d87b4098e1"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"1e50dd30ec1bf65d776668ed1b1cb87a8d48cff981fc178fae0876fa7056c35c","unstructured":"yes","targets":["state#/fields/tunables"]},
"group#0b769f5e3bc3e0c73342ebf8f697a1620f695bbbf941e5bac778fbf414d40fde":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0b769f5e3bc3e0c73342ebf8f697a1620f695bbbf941e5bac778fbf414d40fde","unstructured":"yes","targets":["state#/fields/capabilities"]},
"group#9146d098d597575fd41174cd88e27853e95a0699e11a20f4379315b7c8356742":{"direct_pii":"unresolved","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_517","chunk_sha256":"7b32208caff85676dcbda8c8161fe435a91a288c74697c4eb7ede1465f853cb9","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"9146d098d597575fd41174cd88e27853e95a0699e11a20f4379315b7c8356742","unstructured":"yes","targets":["state#/fields/actor_id"]},
"group#aa208376f1c0df06c99974d1dad75244eb1c02cb3060dfedf5615c0eb02031e4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"aa208376f1c0df06c99974d1dad75244eb1c02cb3060dfedf5615c0eb02031e4","unstructured":"yes","targets":["state#/fields/capabilities/field_type/object/supported_platforms/field_type/array"]},
"group#402f3d117e3f4ae751451f39d6387e936f513fe620b143e28f4e9d91cac228fa":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"402f3d117e3f4ae751451f39d6387e936f513fe620b143e28f4e9d91cac228fa","unstructured":"yes","targets":["state#/fields/capability_id"]},
"group#67c5a396259d6600b45a3ca3efb08716ac66457fa1c19ecf88f9e1140a9a971e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"67c5a396259d6600b45a3ca3efb08716ac66457fa1c19ecf88f9e1140a9a971e","unstructured":"yes","targets":["state#/fields/tunables/field_type/object/cors_origins/field_type/array"]},
"group#3c18f8b5d6af1d9250763fa9745335e3187bf45a2ed77aec4b8018b943a231d6":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"3c18f8b5d6af1d9250763fa9745335e3187bf45a2ed77aec4b8018b943a231d6","unstructured":"no","targets":["state#/fields/tunables/field_type/object/feature_flags/field_type/map"]},
"group#07e89b9dd6cd1b5910875383a053f1e4f02aad7a671dc62ae664686336baf820":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"07e89b9dd6cd1b5910875383a053f1e4f02aad7a671dc62ae664686336baf820","unstructured":"yes","targets":["state#/fields/tunables/field_type/object/feature_flags/field_type/map/@key"]},
"group#c6033f8ffdd18d8670c8f66f400db64880871b05bae2367563c8a2a5369b24ae":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c6033f8ffdd18d8670c8f66f400db64880871b05bae2367563c8a2a5369b24ae","unstructured":"yes","targets":["method_input:handle_event#/methods/handle_event/args"]},
"group#41ef749ecf52a9a71ed5dc39485e566060a430d8e24de6ef454761ef5ad753fb":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"41ef749ecf52a9a71ed5dc39485e566060a430d8e24de6ef454761ef5ad753fb","unstructured":"no","targets":["method_input:handle_event#/methods/handle_event/args/additionalProperties"]},
"group#3fd43a7b9864141f6c2d07cd92d9faf250b861e02696b1a39d706a18ce09d3dd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"3fd43a7b9864141f6c2d07cd92d9faf250b861e02696b1a39d706a18ce09d3dd","unstructured":"yes","targets":["method_input:handle_event#/methods/handle_event/args/properties/element_id"]},
"group#4cf5d2a279d6bb317984bf32e9c373d94e63191f2c88269c29195951ace4b1c0":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_fd9a0b4cef798d0217e1701d_structured-v3_53","chunk_sha256":"e66f188df46a9d947583724dbbb8f717eb9414cf671a6dad2bc05fc94580971a","source_sha256":"9dabcd5445380d403372eca035563a4d76b407f59658489ad4d057d78a074e90","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/docs/content/demos/csx/baseline-reviewer/catalog-with-profile-ui.sef.json","version_id":"ver_fd9a0b4cef798d0217e1701d"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"4cf5d2a279d6bb317984bf32e9c373d94e63191f2c88269c29195951ace4b1c0","unstructured":"yes","targets":["method_input:handle_event#/methods/handle_event/args/properties/event"]},
"group#3a0585c90cda18affea23c99ed713b2dea1893510940d99060cedc0f1fba8ce2":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3a0585c90cda18affea23c99ed713b2dea1893510940d99060cedc0f1fba8ce2","unstructured":"no","targets":["method_input:handle_event#/methods/handle_event/args/properties/expected_revision"]},
"group#a32b70347c816c08d605d67a786c1f57f7038eb9ce68b48503abc863009b6372":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a32b70347c816c08d605d67a786c1f57f7038eb9ce68b48503abc863009b6372","unstructured":"yes","targets":["method_input:handle_event#/methods/handle_event/args/properties/spec_id"]},
"group#61e668e305795aa5d298b3b1c977956ab032c7998e345bad999139a363bae16c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"61e668e305795aa5d298b3b1c977956ab032c7998e345bad999139a363bae16c","unstructured":"yes","targets":["method_result:handle_event#/methods/handle_event/returns"]},
"group#259120dfbc857515e102caf6de0510b717b0aa8476dc70f438af7abcd1da63eb":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"259120dfbc857515e102caf6de0510b717b0aa8476dc70f438af7abcd1da63eb","unstructured":"no","targets":["method_result:handle_event#/methods/handle_event/returns/$defs/UiSpecRecord","method_result:render_page#/methods/render_page/returns/$defs/UiSpecRecord","method_result:update_component#/methods/update_component/returns/$defs/UiSpecRecord"]},
"group#ba9706710c52641a0e2ab1ba07744c33e63e372235180d8b0719aeabf9ccc525":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ba9706710c52641a0e2ab1ba07744c33e63e372235180d8b0719aeabf9ccc525","unstructured":"no","targets":["method_result:handle_event#/methods/handle_event/returns/$defs/UiSpecRecord/additionalProperties","method_result:render_page#/methods/render_page/returns/$defs/UiSpecRecord/additionalProperties","method_result:update_component#/methods/update_component/returns/$defs/UiSpecRecord/additionalProperties"]},
"group#68e646eeb227250f9908d10b375d540adb11ed37dab7f7c538077f8e888f150f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"68e646eeb227250f9908d10b375d540adb11ed37dab7f7c538077f8e888f150f","unstructured":"yes","targets":["method_result:handle_event#/methods/handle_event/returns/$defs/UiSpecRecord/properties/catalog_hash","method_result:render_page#/methods/render_page/returns/$defs/UiSpecRecord/properties/catalog_hash","method_result:update_component#/methods/update_component/returns/$defs/UiSpecRecord/properties/catalog_hash"]},
"group#e08c9d8f219ba65081657d4a6f88d599aabf9937a872fe844c5660524544cb73":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"e08c9d8f219ba65081657d4a6f88d599aabf9937a872fe844c5660524544cb73","unstructured":"no","targets":["method_result:handle_event#/methods/handle_event/returns/$defs/UiSpecRecord/properties/created_at","method_result:render_page#/methods/render_page/returns/$defs/UiSpecRecord/properties/created_at","method_result:update_component#/methods/update_component/returns/$defs/UiSpecRecord/properties/created_at"]},
"group#91ed2e7e4a0dd3cdf5fea3278bf4f74121f1c0ce4f8b92f267ac7aa60d1ec172":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_17","chunk_sha256":"bbe4a7bb9b405dc466cb0ac8d3a7ed8f81a093fa42b862d6b9b7be754b29083b","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"91ed2e7e4a0dd3cdf5fea3278bf4f74121f1c0ce4f8b92f267ac7aa60d1ec172","unstructured":"yes","targets":["method_result:handle_event#/methods/handle_event/returns/$defs/UiSpecRecord/properties/id","method_result:render_page#/methods/render_page/returns/$defs/UiSpecRecord/properties/id","method_result:update_component#/methods/update_component/returns/$defs/UiSpecRecord/properties/id"]},
"group#d2f2e273b40ec130787ab4345776aa1eb9cafe93211eb7b06a16cafbc741c504":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d2f2e273b40ec130787ab4345776aa1eb9cafe93211eb7b06a16cafbc741c504","unstructured":"no","targets":["method_result:handle_event#/methods/handle_event/returns/$defs/UiSpecRecord/properties/revision","method_result:render_page#/methods/render_page/returns/$defs/UiSpecRecord/properties/revision","method_result:update_component#/methods/update_component/returns/$defs/UiSpecRecord/properties/revision"]},
"group#48d73c8404716c990325705cb0569af93a8bfbd6004c2eef0f9aefafa35ef9d5":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"48d73c8404716c990325705cb0569af93a8bfbd6004c2eef0f9aefafa35ef9d5","unstructured":"yes","targets":["method_result:handle_event#/methods/handle_event/returns/$defs/UiSpecRecord/properties/spec","method_result:render_page#/methods/render_page/returns/$defs/UiSpecRecord/properties/spec","method_result:update_component#/methods/update_component/returns/$defs/UiSpecRecord/properties/spec"]},
"group#fe408770528d8e0de26db949e6236fd54e95b6fab6f605616556839425ed7405":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fe408770528d8e0de26db949e6236fd54e95b6fab6f605616556839425ed7405","unstructured":"yes","targets":["method_result:handle_event#/methods/handle_event/returns/$defs/UiSpecRecord/properties/tags","method_result:render_page#/methods/render_page/returns/$defs/UiSpecRecord/properties/tags","method_result:update_component#/methods/update_component/returns/$defs/UiSpecRecord/properties/tags"]},
"group#81a7c11d53ca78cdd6e65ebba95861834410d13a7d27ef78b9a76ffd259cecdc":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"81a7c11d53ca78cdd6e65ebba95861834410d13a7d27ef78b9a76ffd259cecdc","unstructured":"yes","targets":["method_result:handle_event#/methods/handle_event/returns/$defs/UiSpecRecord/properties/tags/items","method_result:render_page#/methods/render_page/returns/$defs/UiSpecRecord/properties/tags/items","method_result:update_component#/methods/update_component/returns/$defs/UiSpecRecord/properties/tags/items"]},
"group#8ea90e87a5e34d262ff4555168a519c3d3ccd21045ac16893d9c823949bea85b":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_8a7c1cd4af7964e33b9b6e46_structured-v3_19","chunk_sha256":"73581eb23297a61bca0235e52fd6289a64e746bec0b4e822ac99b4aa7faf516d","source_sha256":"5b8f6f9b8117bb42ad8466d11d1695f0be9cc31350c2a3aea770614d96d70d3f","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_mapping_schema.json","version_id":"ver_8a7c1cd4af7964e33b9b6e46"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"8ea90e87a5e34d262ff4555168a519c3d3ccd21045ac16893d9c823949bea85b","unstructured":"no","targets":["method_result:handle_event#/methods/handle_event/returns/$defs/UiSpecRecord/properties/updated_at","method_result:render_page#/methods/render_page/returns/$defs/UiSpecRecord/properties/updated_at","method_result:update_component#/methods/update_component/returns/$defs/UiSpecRecord/properties/updated_at"]},
"group#6e32c4ea6344fc96fe8c1b8d3e22bbce9ae2d489e9eb7f8c0a94ae1f9a06760c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6e32c4ea6344fc96fe8c1b8d3e22bbce9ae2d489e9eb7f8c0a94ae1f9a06760c","unstructured":"no","targets":["method_result:handle_event#/methods/handle_event/returns/additionalProperties"]},
"group#c3ea9b80fc9daedb05036bc1544a01fdd707caf39cdc007cb8d1753a9cb84f68":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_154","chunk_sha256":"a086fd564d4dca09ea67a3b479b724433004764ea5e0c04316792d3a8c8e03e4","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"action","source_fingerprint":"c3ea9b80fc9daedb05036bc1544a01fdd707caf39cdc007cb8d1753a9cb84f68","unstructured":"yes","targets":["method_result:handle_event#/methods/handle_event/returns/properties/action"]},
"group#20987238cd5d85861ef3131d1fc96dc9ede96a490ad136a13632f6bae534d0df":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"20987238cd5d85861ef3131d1fc96dc9ede96a490ad136a13632f6bae534d0df","unstructured":"no","targets":["method_result:handle_event#/methods/handle_event/returns/properties/document_revision"]},
"group#04638cf6d6185976aa6675102600237aeef83fcf045de7ec16527d18ef282362":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"04638cf6d6185976aa6675102600237aeef83fcf045de7ec16527d18ef282362","unstructured":"yes","targets":["method_result:handle_event#/methods/handle_event/returns/properties/event"]},
"group#5aa568cb127ce96c36fd995a9a4e7291b46bc688a2339f3e1d3e944842f39237":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5aa568cb127ce96c36fd995a9a4e7291b46bc688a2339f3e1d3e944842f39237","unstructured":"unresolved","targets":["method_result:handle_event#/methods/handle_event/returns/properties/spec"]},
"group#283bfc19054d970e880d436762d49e963588634a6a887f1e117c82340f8350f6":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"283bfc19054d970e880d436762d49e963588634a6a887f1e117c82340f8350f6","unstructured":"unresolved","targets":["method_input:render_page#/methods/render_page/args"]},
"group#fd74e867890e6ce96104ceebe90ab447cba6a8278ab80b58f80f04c476db4488":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fd74e867890e6ce96104ceebe90ab447cba6a8278ab80b58f80f04c476db4488","unstructured":"no","targets":["method_input:render_page#/methods/render_page/args/additionalProperties"]},
"group#a3d38d9fe42e49c7f1228614a5ad415ca06ffd7e3c6c64c86b01195a889fc216":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a3d38d9fe42e49c7f1228614a5ad415ca06ffd7e3c6c64c86b01195a889fc216","unstructured":"yes","targets":["method_input:render_page#/methods/render_page/args/properties/spec_id"]},
"group#54763f4d98869ea3155123a3b24850225a24d3a0f1bbc458635e9566543616e0":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"54763f4d98869ea3155123a3b24850225a24d3a0f1bbc458635e9566543616e0","unstructured":"no","targets":["method_result:render_page#/methods/render_page/returns"]},
"group#06872d3d96afbb682c02975e01e3d4e8019057d318ef972a4379696c5d118bdd":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"06872d3d96afbb682c02975e01e3d4e8019057d318ef972a4379696c5d118bdd","unstructured":"no","targets":["method_result:render_page#/methods/render_page/returns/additionalProperties"]},
"group#8824ff3ba755e3efae50b6d191047eb167e85d9668a46c27bf91ef9de0534dbb":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"8824ff3ba755e3efae50b6d191047eb167e85d9668a46c27bf91ef9de0534dbb","unstructured":"no","targets":["method_result:render_page#/methods/render_page/returns/properties/render_admitted"]},
"group#dd95fb95039ef728e9e0775841424e014d043f7b8653deb7c4be2224d9fe6820":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dd95fb95039ef728e9e0775841424e014d043f7b8653deb7c4be2224d9fe6820","unstructured":"no","targets":["method_result:render_page#/methods/render_page/returns/properties/spec"]},
"group#a1980be02c412b70eceddd04ba5158de532cfb72cba9854beb3e4db0411702ac":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a1980be02c412b70eceddd04ba5158de532cfb72cba9854beb3e4db0411702ac","unstructured":"unresolved","targets":["method_result:render_page#/methods/render_page/returns/properties/spec/anyOf/0"]},
"group#4b02dedf231befa348d5e42c2072f5f4fdcc4551937b453b921e6eaff8b6582c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4b02dedf231befa348d5e42c2072f5f4fdcc4551937b453b921e6eaff8b6582c","unstructured":"no","targets":["method_result:render_page#/methods/render_page/returns/properties/spec/anyOf/1"]},
"group#29e9aa348aa185a92029d4ac097f867fadc98873f65d6274f6ede7fc8a070d54":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"29e9aa348aa185a92029d4ac097f867fadc98873f65d6274f6ede7fc8a070d54","unstructured":"unresolved","targets":["method_input:update_component#/methods/update_component/args"]},
"group#0a796e7250cc9b338725b311da3cc13f4d4bda1e472b7e20b58b63d65ad104b3":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0a796e7250cc9b338725b311da3cc13f4d4bda1e472b7e20b58b63d65ad104b3","unstructured":"no","targets":["method_input:update_component#/methods/update_component/args/additionalProperties"]},
"group#db069e8c924bcf2cad1925450c9f7086162c2b3b2f03a9721abc4b5186e4490d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"db069e8c924bcf2cad1925450c9f7086162c2b3b2f03a9721abc4b5186e4490d","unstructured":"yes","targets":["method_input:update_component#/methods/update_component/args/properties/element_id"]},
"group#dceca14a247fc2641e8b410280ee678873b07f2af173fcf0cfd2b757b4f39eba":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dceca14a247fc2641e8b410280ee678873b07f2af173fcf0cfd2b757b4f39eba","unstructured":"no","targets":["method_input:update_component#/methods/update_component/args/properties/expected_revision"]},
"group#25cc7c6e275d828c1c6a2440527c0f9c271919cb86d03ca94b9262bbb4d6d3a9":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"25cc7c6e275d828c1c6a2440527c0f9c271919cb86d03ca94b9262bbb4d6d3a9","unstructured":"yes","targets":["method_input:update_component#/methods/update_component/args/properties/properties"]},
"group#47e83c1573e2aaf32f333607b476a72c3ee405f088337bc0e09eb17d88e11dfe":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"47e83c1573e2aaf32f333607b476a72c3ee405f088337bc0e09eb17d88e11dfe","unstructured":"yes","targets":["method_input:update_component#/methods/update_component/args/properties/spec_id"]},
"group#ab997b66b32e31b10c45f798d3799dd08356b2bc3660191bb28daa343f517f55":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ab997b66b32e31b10c45f798d3799dd08356b2bc3660191bb28daa343f517f55","unstructured":"unresolved","targets":["method_result:update_component#/methods/update_component/returns"]},
"group#f85189ec48eff618d822c344ef1f5ec11985a97c83e7c3bcaf9accbee907e8d1":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f85189ec48eff618d822c344ef1f5ec11985a97c83e7c3bcaf9accbee907e8d1","unstructured":"no","targets":["method_result:update_component#/methods/update_component/returns/additionalProperties"]},
"group#642f8330a4dd737b4846f83dbbaf9f7e9d3986d2ce8068fee731229b838ca2ad":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"642f8330a4dd737b4846f83dbbaf9f7e9d3986d2ce8068fee731229b838ca2ad","unstructured":"no","targets":["method_result:update_component#/methods/update_component/returns/properties/document_revision"]},
"group#8d84232edf5c835188433fd01c3812b1fb638634e854193d74b88dfa0f9b6db5":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"8d84232edf5c835188433fd01c3812b1fb638634e854193d74b88dfa0f9b6db5","unstructured":"yes","targets":["method_result:update_component#/methods/update_component/returns/properties/spec"]}
}"####,
    }
}
// End source-owned Jev field context.
