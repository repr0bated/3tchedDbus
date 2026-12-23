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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"application_component","ip":[40,960],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"faa604e726fec68072f3ea012cc9a5df95a9258dccfd6e8c0e0ae23ce26d0b8e","unstructured":"yes"} */ /// Plugin name (immutable).
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.web-ui.identity.name@v1"))]
    pub name: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_ef5e4305ff3561fbd47075af_structured-v3_0","chunk_sha256":"bcd48b154e3524f712312f9d8b37c620171d6a9aae5fd6e9727edd1a42cc98ca","source_sha256":"ad76d5f8c1e8b82d9ecf14eecb124d6ce671a2df6e3ac7d80dbd3cd7c58cc2e0","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-to-policy/3b29242c6313395278dc521426e5ed301a3a12c8/go/docs/ocm/oscal/component-definition.json","version_id":"ver_ef5e4305ff3561fbd47075af"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":600,"context":"application_component"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"5e52b4d64e7e19cf0bb91d9380693d8457bcbbe3d58f5ef2d3b76a09f0417e23","unstructured":"yes"} */ /// Semantic version.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.web-ui.identity.version@v1"))]
    pub version: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"application_component","ip":[20,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1a5a80c7fb94605c29a82e61164bdbf19cd5e850ef43685a764cd1e087cb8266","unstructured":"yes"} */ /// Plugin classification.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.web-ui.identity.plugin-type@v1"))]
    pub plugin_type: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"application_component","ip":[40,960],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"0f1bb0c90f11495855538151871b9d0934ce061507a6a9eff2dee56e7c04d96a","unstructured":"yes"} */ /// Asset serving driver.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"application_component","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"2020570ff012f76c7ebd9f8508a1588dc5583008b3a1cf83b323bfa76ab17f41","unstructured":"no"} */ /// Whether UI serving is enabled.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.web-ui.tunables.enabled@v1"))]
    pub enabled: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"application_component","ip":[20,980],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"ba3fe57736043aa3965e6efc0bc4fe95734671bbae84e7133bce5687d2ab45fc","unstructured":"yes"} */ /// CORS allowed origins.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.web-ui.tunables.cors-origins@v1"))]
    pub cors_origins: Vec<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"application_component","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"b1a5d0a5531a2ffa3698a4042801a1fc942f205fd89b7645e01ffdcb77b73c32","unstructured":"no"} */ /// Enable gzip/brotli compression.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.web-ui.tunables.compression@v1"))]
    pub compression: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"d2f34ba3170c24c1c904ca9fadd3a1f1bc206266fd530604aeecdbd92f4c88cc","unstructured":"no"} */ /// Cache TTL for static assets (seconds).
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.web-ui.tunables.cache-ttl@v1"))]
    pub cache_ttl: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"application_component","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"d0b05fab6c2ed7502a9a3d8e3cf7c85527de8c81dbb024f560da7723da742e5e","unstructured":"yes"} */ /// UI theme preference.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.web-ui.tunables.theme@v1"))]
    pub theme: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"application_component","ip":[50,950],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"c0796e58b410181d6415d3f60eab53dc26456bf32c0c858f74c8120287dbe64a","unstructured":"yes"} */ /// Feature flags for progressive rollout.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.web-ui.tunables.feature-flags@v1"))]
    pub feature_flags: HashMap<String, bool>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"application_component","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e06919554eefffc183f0687e210e5fe9fccd0377dda6c8ecfdde982166510c35","unstructured":"unresolved"} */ /// WebSocket configuration.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.web-ui.tunables.websocket@v1"))]
    pub websocket: WebSocketConfig,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"application_component","ip":[20,980],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"70716f384c345d72145626669bb48e96d89dc115e3b61a4681f8710698492691","unstructured":"unresolved"} */ /// API configuration.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.web-ui.tunables.api@v1"))]
    pub api: ApiConfig,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"application_component","ip":[30,970],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"11b0e68dc550e9a4c3838a239a17ba724d11f77393b762906f4e1e53c2f82e9b","unstructured":"yes"} */ /// Security configuration.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"application_component","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"5e50cc05cd39b00bf700be5be7721aeb3281220cb9ebe0bc37159db99aad421f","unstructured":"no"} */ /// Whether WebSocket is enabled.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.web-ui.websocket.enabled@v1"))]
    pub enabled: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"application_component","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"0b774eed97f414384b51a75fcdfd5b33abc3f26c394b59618ed30b30c71cf9fa","unstructured":"no"} */ /// Maximum concurrent WebSocket connections.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.web-ui.websocket.max-connections@v1"))]
    pub max_connections: u32,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"application_component","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"08617da9ca55a8ecc643262af3ea0081f6c03b25d6b2bbb075e5a5bc58dc95b3","unstructured":"no"} */ /// Ping interval in milliseconds.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.web-ui.websocket.ping-interval-ms@v1"))]
    pub ping_interval_ms: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"application_component","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"2204db9d46e5326b81124e2f591a1ab037b238183d6e8d783df016380429a4f9","unstructured":"no"} */ /// Maximum inbound message size in bytes.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a1c9456bada69d30d5089fc327de6716ecfd080ce5c7465f7e1569a7a68f4a3f","unstructured":"no"} */ /// Rate limit in requests per second.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.web-ui.api.rate-limit-rps@v1"))]
    pub rate_limit_rps: u32,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"application_component","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4b25613db1b4f8f95c0b2f543aa4154f982e98a540e14cec8b2e0fc2c5373fe0","unstructured":"no"} */ /// Request timeout in milliseconds.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.web-ui.api.timeout-ms@v1"))]
    pub timeout_ms: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"application_component","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3bb4a6b2d8f2212fb16c22077116ad1c3a6a2368e182b90505fb083c402e2815","unstructured":"unresolved"} */ /// Maximum request payload size in bytes.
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
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_8353","chunk_sha256":"f6a45d4acde9ee40a5d5904054926333740ffa1bf7d681cb47d28e447aecc9c9","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":840,"context":"identity_access","decisions":{"linkable_pii":[960,2380]},"pii":[50,960]},"rubric":"field-context-v5-semantic-choice","secret":"no","semantic_role":"unresolved","source_fingerprint":"4c9bbf7159fd95ce9c46517a938a16bfcc3f3a7dbfb1b5c5f1cd25bf20f2dcca","unstructured":"no"} */ /// Whether authentication is required.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.web-ui.security.require-auth@v1"))]
    pub require_auth: bool,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"identity_access","decisions":{"direct_pii":[980,2280],"linkable_pii":[980,2280],"secret":[890,2230]},"ip":[10,990],"pii":[80,930]},"rubric":"field-context-v5-semantic-choice","secret":"no","semantic_role":"unresolved","source_fingerprint":"539f1e5762b5bbaf57434d943e0a801798a1dd01f9ed1c3f055e2f9e122e8eab","unstructured":"no"} */ /// Session TTL in seconds.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.web-ui.security.session-ttl-seconds@v1"))]
    pub session_ttl_seconds: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"3724c58e900e97e465355fb2d6f9e3b735f29b0f3643dc086702c2a4f299da4c","unstructured":"no"} */ /// Whether CSRF protection is enabled.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.web-ui.security.csrf-enabled@v1"))]
    pub csrf_enabled: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"application_component","ip":[60,940],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a2da24cab626139c1c3ab45bf18493cd8f533b46a5f24169775e22583e4ca125","unstructured":"yes"} */ /// Content-Security-Policy string.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"309bfc30f62283760515697797481f0ddd4a53e74676b3f8580ccf0f30f83c6c","unstructured":"no"} */ /// Whether the plugin can serve static assets.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.web-ui.capabilities.can-serve-static@v1"))]
    pub can_serve_static: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"application_component","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0ede2f79aace1b4e9c1d7fb7f9cc89dd32bd7f01fa7de5ef5ca315a0b8e8f416","unstructured":"no"} */ /// Whether the plugin can proxy API requests.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.web-ui.capabilities.can-proxy-api@v1"))]
    pub can_proxy_api: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3c16f115e7f8d31e9e57ca43f9152ff429598083cd80375c4b8297c530e21b14","unstructured":"no"} */ /// Whether the plugin supports WebSocket.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.web-ui.capabilities.can-websocket@v1"))]
    pub can_websocket: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"application_component","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"90fba94b28241f4cd23dee35725f83f1342c54aeea6cd3818f6c6b8ba0185401","unstructured":"no"} */ /// Whether the plugin supports Server-Sent Events.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.web-ui.capabilities.can-sse@v1"))]
    pub can_sse: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"7f0352ebd01fa04c9503a8f96b3538c03fd73aac5e7e71a29cdfc38bc3a6c399","unstructured":"no"} */ /// Whether hot reload is supported (false for embedded UI).
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.web-ui.capabilities.supports-hot-reload@v1"))]
    pub supports_hot_reload: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"3105bebe858b9028ecd22172e0f27a0745182335c0345b4f770a73e9a990857d","unstructured":"no"} */ /// Whether compression is supported.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.web-ui.capabilities.supports-compression@v1"))]
    pub supports_compression: bool,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_3061","chunk_sha256":"ca013824a69dab966a432e56efb73c9cbbcdc3c7faf5315f3f15aaf1d3e3b252","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":580,"context":"application_component"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"b298c51d0332cb1d18b40cabbae7f184a41a39c5af85cbadaec0f8a4173e127a","unstructured":"no"} */ /// Whether the plugin requires root privileges.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.web-ui.capabilities.requires-root@v1"))]
    pub requires_root: bool,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_11644","chunk_sha256":"d14084204defbf7726de2ae65c235589cc5dc1262aef3a235b1e1dbe9878c6ea","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":730,"context":"application_component"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"b94de4ef13095502a7441d59a6f0c9427d4a43e0b1b817d52152edb5bbeb9783","unstructured":"yes"} */ /// Supported platforms.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_a4bf287e6c75ef47a792e631_structured-v2_2062","chunk_sha256":"7637b0443f22057266dcaa5f7a559358649128ec97af884a4d0257003e929968","source_sha256":"9324021d5d88aeb4ba8f52dd225321bbc64ccc52af0270f9c1b26f1be18ed8ea","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_a4bf287e6c75ef47a792e631"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"identity_access","pii":[1440,420]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"10e559b1aae3ce5d50f15c469810280e51ecf667c23c2a346cbaf6e51824b7c9","unstructured":"yes"} */ /// Immutable identity.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "sch.software.plugin.web-ui.identity@v1"))]
    pub identity: WebUiIdentity,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_501fd17bf51db5d87b4098e1_structured-v2_1437","chunk_sha256":"a234b1f065e939900ac08ffca8ae847d88d630ce32d7e0a5477145092b275fa7","source_sha256":"315eab4d8dab69940b20f818f476416be8b990eb18233a0e761b3126a53da626","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_501fd17bf51db5d87b4098e1"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":840,"context":"application_component"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"c4c0f914de87717e92a77653524fac951c8671d56ee77ecbcc75c2763d0f9a9d","unstructured":"yes"} */ /// Tunable configuration.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.plugin.web-ui.tunables@v1"))]
    pub tunables: WebUiTunables,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"application_component","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5589173dced2abdddc822758caf305823b927c18c54dc7b074224f2e583d365d","unstructured":"yes"} */ /// Read-only capabilities.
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
"group#faa604e726fec68072f3ea012cc9a5df95a9258dccfd6e8c0e0ae23ce26d0b8e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"application_component","ip":[40,960],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"faa604e726fec68072f3ea012cc9a5df95a9258dccfd6e8c0e0ae23ce26d0b8e","unstructured":"yes","targets":["state#/fields/identity/field_type/object/name"]},
"group#5e52b4d64e7e19cf0bb91d9380693d8457bcbbe3d58f5ef2d3b76a09f0417e23":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_ef5e4305ff3561fbd47075af_structured-v3_0","chunk_sha256":"bcd48b154e3524f712312f9d8b37c620171d6a9aae5fd6e9727edd1a42cc98ca","source_sha256":"ad76d5f8c1e8b82d9ecf14eecb124d6ce671a2df6e3ac7d80dbd3cd7c58cc2e0","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-to-policy/3b29242c6313395278dc521426e5ed301a3a12c8/go/docs/ocm/oscal/component-definition.json","version_id":"ver_ef5e4305ff3561fbd47075af"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":600,"context":"application_component"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"5e52b4d64e7e19cf0bb91d9380693d8457bcbbe3d58f5ef2d3b76a09f0417e23","unstructured":"yes","targets":["state#/fields/identity/field_type/object/version"]},
"group#1a5a80c7fb94605c29a82e61164bdbf19cd5e850ef43685a764cd1e087cb8266":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"application_component","ip":[20,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1a5a80c7fb94605c29a82e61164bdbf19cd5e850ef43685a764cd1e087cb8266","unstructured":"yes","targets":["state#/fields/identity/field_type/object/plugin_type"]},
"group#0f1bb0c90f11495855538151871b9d0934ce061507a6a9eff2dee56e7c04d96a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"application_component","ip":[40,960],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"0f1bb0c90f11495855538151871b9d0934ce061507a6a9eff2dee56e7c04d96a","unstructured":"yes","targets":["state#/fields/identity/field_type/object/driver"]},
"group#2020570ff012f76c7ebd9f8508a1588dc5583008b3a1cf83b323bfa76ab17f41":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"application_component","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"2020570ff012f76c7ebd9f8508a1588dc5583008b3a1cf83b323bfa76ab17f41","unstructured":"no","targets":["state#/fields/tunables/field_type/object/enabled"]},
"group#ba3fe57736043aa3965e6efc0bc4fe95734671bbae84e7133bce5687d2ab45fc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"application_component","ip":[20,980],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"ba3fe57736043aa3965e6efc0bc4fe95734671bbae84e7133bce5687d2ab45fc","unstructured":"yes","targets":["state#/fields/tunables/field_type/object/cors_origins"]},
"group#b1a5d0a5531a2ffa3698a4042801a1fc942f205fd89b7645e01ffdcb77b73c32":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"application_component","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"b1a5d0a5531a2ffa3698a4042801a1fc942f205fd89b7645e01ffdcb77b73c32","unstructured":"no","targets":["state#/fields/tunables/field_type/object/compression"]},
"group#d2f34ba3170c24c1c904ca9fadd3a1f1bc206266fd530604aeecdbd92f4c88cc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"d2f34ba3170c24c1c904ca9fadd3a1f1bc206266fd530604aeecdbd92f4c88cc","unstructured":"no","targets":["state#/fields/tunables/field_type/object/cache_ttl"]},
"group#d0b05fab6c2ed7502a9a3d8e3cf7c85527de8c81dbb024f560da7723da742e5e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"application_component","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"d0b05fab6c2ed7502a9a3d8e3cf7c85527de8c81dbb024f560da7723da742e5e","unstructured":"yes","targets":["state#/fields/tunables/field_type/object/theme"]},
"group#c0796e58b410181d6415d3f60eab53dc26456bf32c0c858f74c8120287dbe64a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"application_component","ip":[50,950],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"c0796e58b410181d6415d3f60eab53dc26456bf32c0c858f74c8120287dbe64a","unstructured":"yes","targets":["state#/fields/tunables/field_type/object/feature_flags"]},
"group#e06919554eefffc183f0687e210e5fe9fccd0377dda6c8ecfdde982166510c35":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"application_component","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e06919554eefffc183f0687e210e5fe9fccd0377dda6c8ecfdde982166510c35","unstructured":"unresolved","targets":["state#/fields/tunables/field_type/object/websocket"]},
"group#70716f384c345d72145626669bb48e96d89dc115e3b61a4681f8710698492691":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"application_component","ip":[20,980],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"70716f384c345d72145626669bb48e96d89dc115e3b61a4681f8710698492691","unstructured":"unresolved","targets":["state#/fields/tunables/field_type/object/api"]},
"group#11b0e68dc550e9a4c3838a239a17ba724d11f77393b762906f4e1e53c2f82e9b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"application_component","ip":[30,970],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"11b0e68dc550e9a4c3838a239a17ba724d11f77393b762906f4e1e53c2f82e9b","unstructured":"yes","targets":["state#/fields/tunables/field_type/object/security"]},
"group#5e50cc05cd39b00bf700be5be7721aeb3281220cb9ebe0bc37159db99aad421f":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"application_component","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"5e50cc05cd39b00bf700be5be7721aeb3281220cb9ebe0bc37159db99aad421f","unstructured":"no","targets":["state#/fields/tunables/field_type/object/websocket/field_type/object/enabled"]},
"group#0b774eed97f414384b51a75fcdfd5b33abc3f26c394b59618ed30b30c71cf9fa":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"application_component","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"0b774eed97f414384b51a75fcdfd5b33abc3f26c394b59618ed30b30c71cf9fa","unstructured":"no","targets":["state#/fields/tunables/field_type/object/websocket/field_type/object/max_connections"]},
"group#08617da9ca55a8ecc643262af3ea0081f6c03b25d6b2bbb075e5a5bc58dc95b3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"application_component","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"08617da9ca55a8ecc643262af3ea0081f6c03b25d6b2bbb075e5a5bc58dc95b3","unstructured":"no","targets":["state#/fields/tunables/field_type/object/websocket/field_type/object/ping_interval_ms"]},
"group#2204db9d46e5326b81124e2f591a1ab037b238183d6e8d783df016380429a4f9":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"application_component","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"2204db9d46e5326b81124e2f591a1ab037b238183d6e8d783df016380429a4f9","unstructured":"no","targets":["state#/fields/tunables/field_type/object/websocket/field_type/object/message_size_limit"]},
"group#a1c9456bada69d30d5089fc327de6716ecfd080ce5c7465f7e1569a7a68f4a3f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a1c9456bada69d30d5089fc327de6716ecfd080ce5c7465f7e1569a7a68f4a3f","unstructured":"no","targets":["state#/fields/tunables/field_type/object/api/field_type/object/rate_limit_rps"]},
"group#4b25613db1b4f8f95c0b2f543aa4154f982e98a540e14cec8b2e0fc2c5373fe0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"application_component","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4b25613db1b4f8f95c0b2f543aa4154f982e98a540e14cec8b2e0fc2c5373fe0","unstructured":"no","targets":["state#/fields/tunables/field_type/object/api/field_type/object/timeout_ms"]},
"group#3bb4a6b2d8f2212fb16c22077116ad1c3a6a2368e182b90505fb083c402e2815":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"application_component","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3bb4a6b2d8f2212fb16c22077116ad1c3a6a2368e182b90505fb083c402e2815","unstructured":"unresolved","targets":["state#/fields/tunables/field_type/object/api/field_type/object/max_payload_bytes"]},
"group#4c9bbf7159fd95ce9c46517a938a16bfcc3f3a7dbfb1b5c5f1cd25bf20f2dcca":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_8353","chunk_sha256":"f6a45d4acde9ee40a5d5904054926333740ffa1bf7d681cb47d28e447aecc9c9","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":840,"context":"identity_access","decisions":{"linkable_pii":[960,2380]},"pii":[50,960]},"rubric":"field-context-v5-semantic-choice","secret":"no","semantic_role":"unresolved","source_fingerprint":"4c9bbf7159fd95ce9c46517a938a16bfcc3f3a7dbfb1b5c5f1cd25bf20f2dcca","unstructured":"no","targets":["state#/fields/tunables/field_type/object/security/field_type/object/require_auth"]},
"group#539f1e5762b5bbaf57434d943e0a801798a1dd01f9ed1c3f055e2f9e122e8eab":{"direct_pii":"no","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"identity_access","decisions":{"direct_pii":[980,2280],"linkable_pii":[980,2280],"secret":[890,2230]},"ip":[10,990],"pii":[80,930]},"rubric":"field-context-v5-semantic-choice","secret":"no","semantic_role":"unresolved","source_fingerprint":"539f1e5762b5bbaf57434d943e0a801798a1dd01f9ed1c3f055e2f9e122e8eab","unstructured":"no","targets":["state#/fields/tunables/field_type/object/security/field_type/object/session_ttl_seconds"]},
"group#3724c58e900e97e465355fb2d6f9e3b735f29b0f3643dc086702c2a4f299da4c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"3724c58e900e97e465355fb2d6f9e3b735f29b0f3643dc086702c2a4f299da4c","unstructured":"no","targets":["state#/fields/tunables/field_type/object/security/field_type/object/csrf_enabled"]},
"group#a2da24cab626139c1c3ab45bf18493cd8f533b46a5f24169775e22583e4ca125":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"application_component","ip":[60,940],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a2da24cab626139c1c3ab45bf18493cd8f533b46a5f24169775e22583e4ca125","unstructured":"yes","targets":["state#/fields/tunables/field_type/object/security/field_type/object/csp_policy"]},
"group#309bfc30f62283760515697797481f0ddd4a53e74676b3f8580ccf0f30f83c6c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"309bfc30f62283760515697797481f0ddd4a53e74676b3f8580ccf0f30f83c6c","unstructured":"no","targets":["state#/fields/capabilities/field_type/object/can_serve_static"]},
"group#0ede2f79aace1b4e9c1d7fb7f9cc89dd32bd7f01fa7de5ef5ca315a0b8e8f416":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"application_component","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0ede2f79aace1b4e9c1d7fb7f9cc89dd32bd7f01fa7de5ef5ca315a0b8e8f416","unstructured":"no","targets":["state#/fields/capabilities/field_type/object/can_proxy_api"]},
"group#3c16f115e7f8d31e9e57ca43f9152ff429598083cd80375c4b8297c530e21b14":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3c16f115e7f8d31e9e57ca43f9152ff429598083cd80375c4b8297c530e21b14","unstructured":"no","targets":["state#/fields/capabilities/field_type/object/can_websocket"]},
"group#90fba94b28241f4cd23dee35725f83f1342c54aeea6cd3818f6c6b8ba0185401":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"application_component","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"90fba94b28241f4cd23dee35725f83f1342c54aeea6cd3818f6c6b8ba0185401","unstructured":"no","targets":["state#/fields/capabilities/field_type/object/can_sse"]},
"group#7f0352ebd01fa04c9503a8f96b3538c03fd73aac5e7e71a29cdfc38bc3a6c399":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"7f0352ebd01fa04c9503a8f96b3538c03fd73aac5e7e71a29cdfc38bc3a6c399","unstructured":"no","targets":["state#/fields/capabilities/field_type/object/supports_hot_reload"]},
"group#3105bebe858b9028ecd22172e0f27a0745182335c0345b4f770a73e9a990857d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"3105bebe858b9028ecd22172e0f27a0745182335c0345b4f770a73e9a990857d","unstructured":"no","targets":["state#/fields/capabilities/field_type/object/supports_compression"]},
"group#b298c51d0332cb1d18b40cabbae7f184a41a39c5af85cbadaec0f8a4173e127a":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_3061","chunk_sha256":"ca013824a69dab966a432e56efb73c9cbbcdc3c7faf5315f3f15aaf1d3e3b252","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":580,"context":"application_component"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"b298c51d0332cb1d18b40cabbae7f184a41a39c5af85cbadaec0f8a4173e127a","unstructured":"no","targets":["state#/fields/capabilities/field_type/object/requires_root"]},
"group#b94de4ef13095502a7441d59a6f0c9427d4a43e0b1b817d52152edb5bbeb9783":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_11644","chunk_sha256":"d14084204defbf7726de2ae65c235589cc5dc1262aef3a235b1e1dbe9878c6ea","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":730,"context":"application_component"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"b94de4ef13095502a7441d59a6f0c9427d4a43e0b1b817d52152edb5bbeb9783","unstructured":"yes","targets":["state#/fields/capabilities/field_type/object/supported_platforms"]},
"group#10e559b1aae3ce5d50f15c469810280e51ecf667c23c2a346cbaf6e51824b7c9":{"direct_pii":"unresolved","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_a4bf287e6c75ef47a792e631_structured-v2_2062","chunk_sha256":"7637b0443f22057266dcaa5f7a559358649128ec97af884a4d0257003e929968","source_sha256":"9324021d5d88aeb4ba8f52dd225321bbc64ccc52af0270f9c1b26f1be18ed8ea","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_a4bf287e6c75ef47a792e631"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"identity_access","pii":[1440,420]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"10e559b1aae3ce5d50f15c469810280e51ecf667c23c2a346cbaf6e51824b7c9","unstructured":"yes","targets":["state#/fields/identity"]},
"group#c4c0f914de87717e92a77653524fac951c8671d56ee77ecbcc75c2763d0f9a9d":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_501fd17bf51db5d87b4098e1_structured-v2_1437","chunk_sha256":"a234b1f065e939900ac08ffca8ae847d88d630ce32d7e0a5477145092b275fa7","source_sha256":"315eab4d8dab69940b20f818f476416be8b990eb18233a0e761b3126a53da626","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_501fd17bf51db5d87b4098e1"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":840,"context":"application_component"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"c4c0f914de87717e92a77653524fac951c8671d56ee77ecbcc75c2763d0f9a9d","unstructured":"yes","targets":["state#/fields/tunables"]},
"group#5589173dced2abdddc822758caf305823b927c18c54dc7b074224f2e583d365d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"application_component","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5589173dced2abdddc822758caf305823b927c18c54dc7b074224f2e583d365d","unstructured":"yes","targets":["state#/fields/capabilities"]},
"group#64b66f59e4ba69820e2f436fcea384cb9bfb01e5124321dfa4b3f153c1eb0679":{"direct_pii":"unresolved","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_517","chunk_sha256":"7b32208caff85676dcbda8c8161fe435a91a288c74697c4eb7ede1465f853cb9","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"identity_access","pii":[1640,260]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"64b66f59e4ba69820e2f436fcea384cb9bfb01e5124321dfa4b3f153c1eb0679","unstructured":"yes","targets":["state#/fields/actor_id"]},
"group#c06db527ec008aeb91474cc960dfa49bb66a2db980dd9af65498190965c54e96":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"application_component","ip":[20,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"c06db527ec008aeb91474cc960dfa49bb66a2db980dd9af65498190965c54e96","unstructured":"yes","targets":["state#/fields/capabilities/field_type/object/supported_platforms/field_type/array"]},
"group#ada3c445d7146ec66f122cc1c765e31f703b49d5ac3a76dc15b4464240e3ca27":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"identity_access","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"ada3c445d7146ec66f122cc1c765e31f703b49d5ac3a76dc15b4464240e3ca27","unstructured":"yes","targets":["state#/fields/capability_id"]},
"group#15fa60ed6253c79e47ebcbaec1ec238f5be0be9777970c750cb80043bbba7283":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"application_component","ip":[20,990],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"15fa60ed6253c79e47ebcbaec1ec238f5be0be9777970c750cb80043bbba7283","unstructured":"yes","targets":["state#/fields/tunables/field_type/object/cors_origins/field_type/array"]},
"group#de360dc98b05658ccb797d13bd44520421831b05b8f4178e3e4e41b4a0144cd9":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"de360dc98b05658ccb797d13bd44520421831b05b8f4178e3e4e41b4a0144cd9","unstructured":"no","targets":["state#/fields/tunables/field_type/object/feature_flags/field_type/map"]},
"group#5e89b788224f65bf162c53f4d2a3ec3c94a783c7eea170652a4e6a7ee49fa548":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"structural_metadata","ip":[20,980],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5e89b788224f65bf162c53f4d2a3ec3c94a783c7eea170652a4e6a7ee49fa548","unstructured":"yes","targets":["state#/fields/tunables/field_type/object/feature_flags/field_type/map/@key"]},
"group#a0267ac7c253ed7c04f13189e109d865b98360199e7b765604c13ae5eb768144":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"workflow_operation","ip":[30,970],"pii":[430,570]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a0267ac7c253ed7c04f13189e109d865b98360199e7b765604c13ae5eb768144","unstructured":"yes","targets":["method_input:handle_event#/methods/handle_event/args"]},
"group#73ddd7b3896c6dab3f5e4003724df5aeca5b58581211ad9da203cc4c5b0b54eb":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"code_schema","ip":[80,930],"pii":[140,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"73ddd7b3896c6dab3f5e4003724df5aeca5b58581211ad9da203cc4c5b0b54eb","unstructured":"no","targets":["method_input:handle_event#/methods/handle_event/args/additionalProperties"]},
"group#e9c2f65c3d78723ca032b32b5374f9a0703fae29fbf730a5a75bdc9fad370fd7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"workflow_operation","ip":[20,980],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"e9c2f65c3d78723ca032b32b5374f9a0703fae29fbf730a5a75bdc9fad370fd7","unstructured":"yes","targets":["method_input:handle_event#/methods/handle_event/args/properties/element_id"]},
"group#15dcb194382b7230cb9fdd5a4fb4033e29e5876a400e10a1df5d6e904b7c7070":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_fd9a0b4cef798d0217e1701d_structured-v3_53","chunk_sha256":"e66f188df46a9d947583724dbbb8f717eb9414cf671a6dad2bc05fc94580971a","source_sha256":"9dabcd5445380d403372eca035563a4d76b407f59658489ad4d057d78a074e90","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/docs/content/demos/csx/baseline-reviewer/catalog-with-profile-ui.sef.json","version_id":"ver_fd9a0b4cef798d0217e1701d"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":940,"context":"workflow_operation"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"15dcb194382b7230cb9fdd5a4fb4033e29e5876a400e10a1df5d6e904b7c7070","unstructured":"yes","targets":["method_input:handle_event#/methods/handle_event/args/properties/event"]},
"group#eb680ea8955ec69004ea42063fb1061dc31e3950687ef2fe8747373b82869a46":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"workflow_operation","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"eb680ea8955ec69004ea42063fb1061dc31e3950687ef2fe8747373b82869a46","unstructured":"no","targets":["method_input:handle_event#/methods/handle_event/args/properties/expected_revision"]},
"group#b61f2787b0a3b270bd84ed81cd520f082b3a6383ea16bb292ac48a6f3f4593a2":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"structural_metadata","ip":[40,960],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b61f2787b0a3b270bd84ed81cd520f082b3a6383ea16bb292ac48a6f3f4593a2","unstructured":"yes","targets":["method_input:handle_event#/methods/handle_event/args/properties/spec_id"]},
"group#f84a00671102b73a6b9119357d7d81d15a107ac95d0eca1cb125cf3b2fa3d3e1":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"code_schema","ip":[120,890],"pii":[180,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f84a00671102b73a6b9119357d7d81d15a107ac95d0eca1cb125cf3b2fa3d3e1","unstructured":"yes","targets":["method_result:handle_event#/methods/handle_event/returns"]},
"group#5d3dae3d711d73c74712f5bf28401e75ad312feacfd847c238e08a7772eb0f66":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"code_schema","ip":[140,860],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5d3dae3d711d73c74712f5bf28401e75ad312feacfd847c238e08a7772eb0f66","unstructured":"no","targets":["method_result:handle_event#/methods/handle_event/returns/$defs/UiSpecRecord","method_result:render_page#/methods/render_page/returns/$defs/UiSpecRecord","method_result:update_component#/methods/update_component/returns/$defs/UiSpecRecord"]},
"group#4da6852004174509a9c4c924b385936c77d70e84695d4a26ff767631d6cf7dec":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"code_schema","ip":[100,910],"pii":[140,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4da6852004174509a9c4c924b385936c77d70e84695d4a26ff767631d6cf7dec","unstructured":"no","targets":["method_result:handle_event#/methods/handle_event/returns/$defs/UiSpecRecord/additionalProperties","method_result:render_page#/methods/render_page/returns/$defs/UiSpecRecord/additionalProperties","method_result:update_component#/methods/update_component/returns/$defs/UiSpecRecord/additionalProperties"]},
"group#456b597154a5e69ef910aa6c172bede944a6bc5126fb4b3a45b62d082ccbaea6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"structural_metadata","ip":[20,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"456b597154a5e69ef910aa6c172bede944a6bc5126fb4b3a45b62d082ccbaea6","unstructured":"yes","targets":["method_result:handle_event#/methods/handle_event/returns/$defs/UiSpecRecord/properties/catalog_hash","method_result:render_page#/methods/render_page/returns/$defs/UiSpecRecord/properties/catalog_hash","method_result:update_component#/methods/update_component/returns/$defs/UiSpecRecord/properties/catalog_hash"]},
"group#943cf2f5c912a6f364431a08b7d92e3035f032886f054cc6d70b9fbcc9077c69":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"structural_metadata","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"943cf2f5c912a6f364431a08b7d92e3035f032886f054cc6d70b9fbcc9077c69","unstructured":"no","targets":["method_result:handle_event#/methods/handle_event/returns/$defs/UiSpecRecord/properties/created_at","method_result:render_page#/methods/render_page/returns/$defs/UiSpecRecord/properties/created_at","method_result:update_component#/methods/update_component/returns/$defs/UiSpecRecord/properties/created_at"]},
"group#91ed2e7e4a0dd3cdf5fea3278bf4f74121f1c0ce4f8b92f267ac7aa60d1ec172":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_17","chunk_sha256":"bbe4a7bb9b405dc466cb0ac8d3a7ed8f81a093fa42b862d6b9b7be754b29083b","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"91ed2e7e4a0dd3cdf5fea3278bf4f74121f1c0ce4f8b92f267ac7aa60d1ec172","unstructured":"yes","targets":["method_result:handle_event#/methods/handle_event/returns/$defs/UiSpecRecord/properties/id","method_result:render_page#/methods/render_page/returns/$defs/UiSpecRecord/properties/id","method_result:update_component#/methods/update_component/returns/$defs/UiSpecRecord/properties/id"]},
"group#ad3f839b6f8c80baba55d6ff04de029ffc833efa3d0fa63269f5a6a68210bb8e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"structural_metadata","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ad3f839b6f8c80baba55d6ff04de029ffc833efa3d0fa63269f5a6a68210bb8e","unstructured":"no","targets":["method_result:handle_event#/methods/handle_event/returns/$defs/UiSpecRecord/properties/revision","method_result:render_page#/methods/render_page/returns/$defs/UiSpecRecord/properties/revision","method_result:update_component#/methods/update_component/returns/$defs/UiSpecRecord/properties/revision"]},
"group#7662c0dc0792cab0a94f7bb2dae5ebf3e695b4a8f42488a4c5c18d3b7781c78d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":280,"context":"application_component","ip":[250,760],"pii":[250,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7662c0dc0792cab0a94f7bb2dae5ebf3e695b4a8f42488a4c5c18d3b7781c78d","unstructured":"yes","targets":["method_result:handle_event#/methods/handle_event/returns/$defs/UiSpecRecord/properties/spec","method_result:render_page#/methods/render_page/returns/$defs/UiSpecRecord/properties/spec","method_result:update_component#/methods/update_component/returns/$defs/UiSpecRecord/properties/spec"]},
"group#4369315de028aebda556e743a3b42e14e22d54b7351960c4ae95d6d0bb35c39f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"structural_metadata","ip":[40,970],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4369315de028aebda556e743a3b42e14e22d54b7351960c4ae95d6d0bb35c39f","unstructured":"yes","targets":["method_result:handle_event#/methods/handle_event/returns/$defs/UiSpecRecord/properties/tags","method_result:render_page#/methods/render_page/returns/$defs/UiSpecRecord/properties/tags","method_result:update_component#/methods/update_component/returns/$defs/UiSpecRecord/properties/tags"]},
"group#a30021931148853e9e3ff36f8c42b0238df3edbf0b249fa40e806595478a7f75":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"structural_metadata","ip":[40,970],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a30021931148853e9e3ff36f8c42b0238df3edbf0b249fa40e806595478a7f75","unstructured":"yes","targets":["method_result:handle_event#/methods/handle_event/returns/$defs/UiSpecRecord/properties/tags/items","method_result:render_page#/methods/render_page/returns/$defs/UiSpecRecord/properties/tags/items","method_result:update_component#/methods/update_component/returns/$defs/UiSpecRecord/properties/tags/items"]},
"group#936050012123e4c34d9626c757dbc9946cdb86ec2cdb24dacaf3cac37310b0bf":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_8a7c1cd4af7964e33b9b6e46_structured-v3_19","chunk_sha256":"73581eb23297a61bca0235e52fd6289a64e746bec0b4e822ac99b4aa7faf516d","source_sha256":"5b8f6f9b8117bb42ad8466d11d1695f0be9cc31350c2a3aea770614d96d70d3f","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_mapping_schema.json","version_id":"ver_8a7c1cd4af7964e33b9b6e46"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":770,"context":"structural_metadata"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"936050012123e4c34d9626c757dbc9946cdb86ec2cdb24dacaf3cac37310b0bf","unstructured":"no","targets":["method_result:handle_event#/methods/handle_event/returns/$defs/UiSpecRecord/properties/updated_at","method_result:render_page#/methods/render_page/returns/$defs/UiSpecRecord/properties/updated_at","method_result:update_component#/methods/update_component/returns/$defs/UiSpecRecord/properties/updated_at"]},
"group#c387a60af305e45dc72afa5c8c953f95482f1fecbecb2bd96329df20b330cef3":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"code_schema","ip":[40,970],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c387a60af305e45dc72afa5c8c953f95482f1fecbecb2bd96329df20b330cef3","unstructured":"no","targets":["method_result:handle_event#/methods/handle_event/returns/additionalProperties"]},
"group#2a435acd40368ee213b2a78c435456666d497c382d5320b9ef5b4dbb1b4021a1":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_154","chunk_sha256":"a086fd564d4dca09ea67a3b479b724433004764ea5e0c04316792d3a8c8e03e4","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":920,"context":"workflow_operation"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"action","source_fingerprint":"2a435acd40368ee213b2a78c435456666d497c382d5320b9ef5b4dbb1b4021a1","unstructured":"yes","targets":["method_result:handle_event#/methods/handle_event/returns/properties/action"]},
"group#06f668b846b7f08f9df97f0a74501b8220d64481b8a7009149f8adde5a452470":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"structural_metadata","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"06f668b846b7f08f9df97f0a74501b8220d64481b8a7009149f8adde5a452470","unstructured":"no","targets":["method_result:handle_event#/methods/handle_event/returns/properties/document_revision"]},
"group#a2df2f6277c7eb3e2e8ca69555c87dd56d18d57fa93beabf8d0b6442e98a40bf":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"workflow_operation","ip":[10,990],"pii":[240,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a2df2f6277c7eb3e2e8ca69555c87dd56d18d57fa93beabf8d0b6442e98a40bf","unstructured":"yes","targets":["method_result:handle_event#/methods/handle_event/returns/properties/event"]},
"group#2f1a146ce8e908cfb29b1343053141718f69dd04a5ab28ef56532bb2a9348a30":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"workflow_operation","ip":[120,880],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2f1a146ce8e908cfb29b1343053141718f69dd04a5ab28ef56532bb2a9348a30","unstructured":"unresolved","targets":["method_result:handle_event#/methods/handle_event/returns/properties/spec"]},
"group#174221cdbb4e37b04cdeeaf5f3cd8de311465ea30d4f6c6f80e2ee080ccdbfc3":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"structural_metadata","ip":[60,950],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"174221cdbb4e37b04cdeeaf5f3cd8de311465ea30d4f6c6f80e2ee080ccdbfc3","unstructured":"unresolved","targets":["method_input:render_page#/methods/render_page/args"]},
"group#65ec52a695430b5706944874d8b1b850a228f9d2dd6888a866e3af64a1cb2bbb":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"code_schema","ip":[20,980],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"65ec52a695430b5706944874d8b1b850a228f9d2dd6888a866e3af64a1cb2bbb","unstructured":"no","targets":["method_input:render_page#/methods/render_page/args/additionalProperties"]},
"group#6e23125b725d200f8eeb552a859a19957ef82eff3196b27cbc247ca9a2d876e9":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"structural_metadata","ip":[30,970],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6e23125b725d200f8eeb552a859a19957ef82eff3196b27cbc247ca9a2d876e9","unstructured":"yes","targets":["method_input:render_page#/methods/render_page/args/properties/spec_id"]},
"group#8cb09e4bfb93a0f270c8110c9b4013efdf927eb4e4f2de4c0730f5827cfe5dd4":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"structural_metadata","ip":[80,930],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8cb09e4bfb93a0f270c8110c9b4013efdf927eb4e4f2de4c0730f5827cfe5dd4","unstructured":"no","targets":["method_result:render_page#/methods/render_page/returns"]},
"group#6347f290da0e6beab9e99b7c598740d09b5d0fa87cc67723eea0049482b7834c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"code_schema","ip":[20,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6347f290da0e6beab9e99b7c598740d09b5d0fa87cc67723eea0049482b7834c","unstructured":"no","targets":["method_result:render_page#/methods/render_page/returns/additionalProperties"]},
"group#b4385949dcaa09dc9756434a75f13a8ad424fcee4f3bbf61fc853b405da3f821":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"b4385949dcaa09dc9756434a75f13a8ad424fcee4f3bbf61fc853b405da3f821","unstructured":"no","targets":["method_result:render_page#/methods/render_page/returns/properties/render_admitted"]},
"group#a7b1974a6ee530e5c802a5d6526d363c3306c88c5595413344c25fc972743dbe":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"application_component","ip":[130,870],"pii":[130,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a7b1974a6ee530e5c802a5d6526d363c3306c88c5595413344c25fc972743dbe","unstructured":"no","targets":["method_result:render_page#/methods/render_page/returns/properties/spec"]},
"group#1fb374099b16315df1a05cdd5af6ee815d279a97386a0486b1908c7a558386a9":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"structural_metadata","ip":[70,940],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1fb374099b16315df1a05cdd5af6ee815d279a97386a0486b1908c7a558386a9","unstructured":"unresolved","targets":["method_result:render_page#/methods/render_page/returns/properties/spec/anyOf/0"]},
"group#3182a0c2b01c6b97b403ffcba618694bc9c2a34c06b608b35452954a445469cd":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"structural_metadata","ip":[20,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3182a0c2b01c6b97b403ffcba618694bc9c2a34c06b608b35452954a445469cd","unstructured":"no","targets":["method_result:render_page#/methods/render_page/returns/properties/spec/anyOf/1"]},
"group#6b119b766093d7c02c2103763c9162fe6390dd5cf3c2823a92cbfc6e43eefff3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"structural_metadata","ip":[90,910],"pii":[230,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6b119b766093d7c02c2103763c9162fe6390dd5cf3c2823a92cbfc6e43eefff3","unstructured":"unresolved","targets":["method_input:update_component#/methods/update_component/args"]},
"group#2a5e4a90dd50166332659ea106dbb9e2accf40c15e2b25efebc46df645d7cf7b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"structural_metadata","ip":[30,970],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2a5e4a90dd50166332659ea106dbb9e2accf40c15e2b25efebc46df645d7cf7b","unstructured":"no","targets":["method_input:update_component#/methods/update_component/args/additionalProperties"]},
"group#ebe66254169acd1c20a38925a78b9add9a494381641ce6bdd16c50ed248e45fa":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"application_component","ip":[30,970],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ebe66254169acd1c20a38925a78b9add9a494381641ce6bdd16c50ed248e45fa","unstructured":"yes","targets":["method_input:update_component#/methods/update_component/args/properties/element_id"]},
"group#a2ed6fbafe0a93a2a7986924a03ab6895c37fc26424e62209686600e5830d281":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"structural_metadata","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a2ed6fbafe0a93a2a7986924a03ab6895c37fc26424e62209686600e5830d281","unstructured":"no","targets":["method_input:update_component#/methods/update_component/args/properties/expected_revision"]},
"group#f5ec2cf77a846c1d0a107c8e088366a9cbf6f36783cd6b2d57fca4177eefd8e8":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"application_component","ip":[180,830],"pii":[450,550]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f5ec2cf77a846c1d0a107c8e088366a9cbf6f36783cd6b2d57fca4177eefd8e8","unstructured":"yes","targets":["method_input:update_component#/methods/update_component/args/properties/properties"]},
"group#3e5ef03ec41f31dba1da86a72329e65f3469d8ccf07fdd17b85eaf908fe6e303":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"structural_metadata","ip":[20,980],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3e5ef03ec41f31dba1da86a72329e65f3469d8ccf07fdd17b85eaf908fe6e303","unstructured":"yes","targets":["method_input:update_component#/methods/update_component/args/properties/spec_id"]},
"group#8575448b3828ae98aae0cc4693132ca604509eda396a595a59f24ad1f34011d3":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"structural_metadata","ip":[90,920],"pii":[210,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8575448b3828ae98aae0cc4693132ca604509eda396a595a59f24ad1f34011d3","unstructured":"unresolved","targets":["method_result:update_component#/methods/update_component/returns"]},
"group#d1a37ed7b6a13de00d06e0eab22f9676557aa4e08d155f521bed237d9bd10ad3":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"code_schema","ip":[40,960],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d1a37ed7b6a13de00d06e0eab22f9676557aa4e08d155f521bed237d9bd10ad3","unstructured":"no","targets":["method_result:update_component#/methods/update_component/returns/additionalProperties"]},
"group#9cba97adea20d7c57b6f45457d6d5864e0663ea4c32188dc20fa8e8664b80f9d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"structural_metadata","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9cba97adea20d7c57b6f45457d6d5864e0663ea4c32188dc20fa8e8664b80f9d","unstructured":"no","targets":["method_result:update_component#/methods/update_component/returns/properties/document_revision"]},
"group#b63f9b06fee0a86c485b272df2966faa456a3adfd18ece0aee87adc0fed7b985":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"application_component","ip":[160,850],"pii":[220,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"b63f9b06fee0a86c485b272df2966faa456a3adfd18ece0aee87adc0fed7b985","unstructured":"yes","targets":["method_result:update_component#/methods/update_component/returns/properties/spec"]}
}"####,
    }
}
// End source-owned Jev field context.
