//! Antigravity SDK provider plugin.
//!
//! Publishes the proven native credential, safety policy, provider route and
//! local response-usage surface through PluginSchema. Gemini model catalog
//! ownership lives on the delegated `llm_plugin` (default
//! `threetched`) — this plugin only holds `llm_plugin` /
//! `provider_route` / `selected_model` references.

use anyhow::Result;
use async_trait::async_trait;
use op_state::{ApplyResult, Checkpoint, PluginCapabilities, StateDiff, StatePlugin};
use op_state_store::PluginSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use simd_json::OwnedValue as Value;
use std::collections::HashMap;

/// Vertex AI authentication configuration.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.software.antigravity.vertex-auth.schema@v1"))]
pub struct VertexAuth {
    /// Whether Vertex AI is enabled.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.antigravity.vertex-auth.enabled@v1"))]
    pub enabled: bool,
    /// Whether to use the Vertex AI backend (true) or the Gemini API (false).
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.service.antigravity.vertex-auth.use-vertexai@v1"))]
    pub use_vertexai: String,
    /// Google Cloud project ID.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "exp.service.antigravity.vertex-auth.project@v1"))]
    pub project: String,
    /// Google Cloud location/region.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "exp.service.antigravity.vertex-auth.location@v1"))]
    pub location: String,
    /// Vertex AI API endpoint URL.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.service.antigravity.vertex-auth.api-endpoint@v1"))]
    pub api_endpoint: String,
    /// Credentials type used for Vertex AI.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.antigravity.vertex-auth.credentials-type@v1"))]
    pub credentials_type: String,
    /// Service account email for Vertex AI.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "exp.service.antigravity.vertex-auth.service-account@v1"))]
    pub service_account_email: String,
    /// Quota project for Vertex AI billing.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "exp.service.antigravity.vertex-auth.quota-project@v1"))]
    pub quota_project: String,
}

/// A single API key configuration.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.software.antigravity.api-key.schema@v1"))]
pub struct ApiKey {
    /// Whether the key is configured.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.antigravity.api-key.configured@v1"))]
    pub configured: bool,
    /// Environment variable holding the key.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.service.antigravity.api-key.env-var@v1"))]
    pub env_var: String,
    /// Masked value displayed in the UI.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "exp.software.antigravity.api-key.masked-value@v1"))]
    pub masked_value: String,
    /// Restriction class for the key.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.antigravity.api-key.restriction@v1"))]
    pub restriction: String,
}

/// Map of API keys by service name.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.software.antigravity.api-keys.schema@v1"))]
pub struct ApiKeys {
    /// Generative Language API key.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.service.antigravity.api-keys.generative-language@v1"))]
    pub generative_language: ApiKey,
    /// Vertex AI API key.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.service.antigravity.api-keys.vertex-ai@v1"))]
    pub vertex_ai: ApiKey,
}

/// OAuth bridge status.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.software.antigravity.oauth-bridge.schema@v1"))]
pub struct OauthBridge {
    /// Bridge URL.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.service.antigravity.oauth-bridge.url@v1"))]
    pub url: String,
    /// Bridge status.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.antigravity.oauth-bridge.status@v1"))]
    pub status: String,
    /// Bridge version.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.antigravity.oauth-bridge.version@v1"))]
    pub version: String,
}

/// Antigravity authentication state.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.software.antigravity.auth.schema@v1"))]
pub struct Auth {
    /// Authentication method.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.service.antigravity.auth.method@v1"))]
    pub method: String,
    /// Identity provider.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "exp.service.antigravity.auth.provider@v1"))]
    pub provider: String,
    /// Token source (e.g. gcloud).
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "src.service.antigravity.auth.token-source@v1"))]
    pub token_source: String,
    /// Path to the token file.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.service.antigravity.auth.token-file@v1"))]
    pub token_file: String,
    /// Whether the current token is valid.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.antigravity.auth.token-valid@v1"))]
    pub token_valid: bool,
    /// Token expiry timestamp, null when not known.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.antigravity.auth.token-expiry@v1"))]
    pub token_expiry: Option<JsonValue>,
    /// OAuth scopes granted.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "exp.service.antigravity.auth.scopes@v1"))]
    pub scopes: Vec<String>,
    /// Vertex AI authentication details.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.service.antigravity.auth.vertex-ai@v1"))]
    pub vertex_ai: VertexAuth,
    /// Configured API keys.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.service.antigravity.auth.api-keys@v1"))]
    pub api_keys: ApiKeys,
    /// OAuth bridge endpoint.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.service.antigravity.auth.oauth-bridge@v1"))]
    pub oauth_bridge: OauthBridge,
}

/// Google Cloud project metadata.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.software.antigravity.project.schema@v1"))]
pub struct Project {
    /// Google Cloud project ID.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "exp.service.antigravity.project.id@v1"))]
    pub project_id: String,
    /// Numeric project identifier.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "exp.service.antigravity.project.number@v1"))]
    pub project_number: String,
    /// Display name of the project.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "exp.service.antigravity.project.name@v1"))]
    pub name: String,
    /// Default location/region.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "exp.service.antigravity.project.location@v1"))]
    pub location: String,
    /// Region (same as location for Antigravity).
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "exp.service.antigravity.project.region@v1"))]
    pub region: String,
    /// Enabled Google Cloud APIs.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.service.antigravity.project.api-enabled@v1"))]
    pub api_enabled: Vec<String>,
    /// Project labels.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.service.antigravity.project.labels@v1"))]
    pub labels: HashMap<String, String>,
}

/// Thinking mode configuration.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.software.antigravity.thinking-config.schema@v1"))]
pub struct ThinkingConfig {
    /// Whether to include thoughts in the output.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.antigravity.thinking-config.include-thoughts@v1"))]
    pub include_thoughts: bool,
    /// Thinking budget in tokens.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.antigravity.thinking-config.budget@v1"))]
    pub thinking_budget: i64,
}

/// Default generation settings for a specific use case.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.software.antigravity.generation-defaults.schema@v1"))]
pub struct GenerationDefaultsEntry {
    /// Sampling temperature.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.service.antigravity.generation-defaults.temperature@v1"))]
    pub temperature: f64,
    /// Nucleus sampling threshold.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.service.antigravity.generation-defaults.top-p@v1"))]
    pub top_p: f64,
    /// Top-k sampling threshold.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.service.antigravity.generation-defaults.top-k@v1"))]
    pub top_k: i64,
    /// Maximum output tokens.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.service.antigravity.generation-defaults.max-output-tokens@v1"))]
    pub max_output_tokens: i64,
    /// Optional thinking override.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "sch.software.antigravity.generation-defaults.thinking-config@v1"))]
    pub thinking_config: Option<ThinkingConfig>,
}

/// Default generation settings by use case.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.software.antigravity.generation-defaults-map.schema@v1"))]
pub struct GenerationDefaults {
    /// General chat defaults.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.service.antigravity.generation-defaults.chat@v1"))]
    pub chat: GenerationDefaultsEntry,
    /// Code generation defaults.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.service.antigravity.generation-defaults.code@v1"))]
    pub code: GenerationDefaultsEntry,
    /// Reasoning defaults.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.service.antigravity.generation-defaults.reasoning@v1"))]
    pub reasoning: GenerationDefaultsEntry,
    /// Creative generation defaults.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.service.antigravity.generation-defaults.creative@v1"))]
    pub creative: GenerationDefaultsEntry,
    /// Precise generation defaults.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.service.antigravity.generation-defaults.precise@v1"))]
    pub precise: GenerationDefaultsEntry,
}

/// Generation configuration controls.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.software.antigravity.generation-config.schema@v1"))]
pub struct GenerationConfig {
    /// Sampling temperature.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.service.antigravity.generation-config.temperature@v1"))]
    pub temperature: f64,
    /// Nucleus sampling threshold.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.service.antigravity.generation-config.top-p@v1"))]
    pub top_p: f64,
    /// Top-k sampling threshold.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.service.antigravity.generation-config.top-k@v1"))]
    pub top_k: i64,
    /// Maximum output tokens.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.service.antigravity.generation-config.max-output-tokens@v1"))]
    pub max_output_tokens: i64,
    /// Number of candidate responses to generate.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.antigravity.generation-config.candidate-count@v1"))]
    pub candidate_count: i64,
    /// Stop sequences.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.service.antigravity.generation-config.stop-sequences@v1"))]
    pub stop_sequences: Vec<String>,
    /// Response modalities.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "exp.service.antigravity.generation-config.response-modalities@v1"))]
    pub response_modalities: Vec<String>,
    /// Presence penalty.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.service.antigravity.generation-config.presence-penalty@v1"))]
    pub presence_penalty: f64,
    /// Frequency penalty.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.service.antigravity.generation-config.frequency-penalty@v1"))]
    pub frequency_penalty: f64,
    /// Deterministic seed, null for random.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.service.antigravity.generation-config.seed@v1"))]
    pub seed: Option<JsonValue>,
    /// Thinking mode configuration.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "sch.software.antigravity.generation-config.thinking-config@v1"))]
    pub thinking_config: ThinkingConfig,
    /// Per-use-case defaults.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "sch.software.antigravity.generation-config.defaults@v1"))]
    pub defaults: GenerationDefaults,
}

/// A single safety filter threshold.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.software.antigravity.safety-setting.schema@v1"))]
pub struct SafetySetting {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"application_component","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3214fbe29c56c5cd401abf23e2fe9ec801640cc312da845f2dd41af7ef6e1647","unstructured":"yes"} */ /// Harm category.
    #[serde(default)]
    #[schemars(
        regex(pattern = "^HARM_CATEGORY_(UNSPECIFIED|HARASSMENT|HATE_SPEECH|SEXUALLY_EXPLICIT|DANGEROUS_CONTENT|CIVIC_INTEGRITY)$"),
        extend("x-oscal-subid" = "obs.software.antigravity.safety-setting.category@v1")
    )]
    pub category: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"application_component","ip":[10,1000],"pii":[0,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"356a580cbf8500aa22c234be43e421a886a46c253563dac0938176d58524ec5f","unstructured":"yes"} */ /// Default blocking threshold.
    #[serde(default)]
    #[schemars(
        regex(pattern = "^(HARM_BLOCK_THRESHOLD_UNSPECIFIED|BLOCK_LOW_AND_ABOVE|BLOCK_MEDIUM_AND_ABOVE|BLOCK_ONLY_HIGH|BLOCK_NONE|OFF)$"),
        extend("x-oscal-subid" = "mut.service.antigravity.safety-setting.threshold@v1")
    )]
    pub threshold: String,
}

/// Sanitized status emitted by the native Google credential owner.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-opdbus-exact-json-schema" = true))]
pub struct AntigravityAuthStatus {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_281d6a31c6061ee16378e499_structured-v3_11","chunk_sha256":"0fe817002a71792a71497db472354878af0bda45a9e9cd07e95c685c9ca163ac","source_sha256":"800ac0212d43c1b228e55e931ca31c2c25ee7ec7b9d1702a2973a64553458acf","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/internal_spec_documents/caching_spec.md","version_id":"ver_281d6a31c6061ee16378e499"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":990,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"credential","source_fingerprint":"dcac300dc069de62e05098dc482ecf4dd1e5d6082773cbc59babe77488c91279","unstructured":"unresolved"} */ /// Native credential kind (`authorized_user`, `service_account`, `api_key`, or `none`).
    pub credential_type: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"identity_access","decisions":{"direct_pii":[950,2150],"linkable_pii":[950,2150],"secret":[960,2680]},"ip":[0,1000],"pii":[20,980]},"rubric":"field-context-v5-semantic-choice","secret":"no","semantic_role":"unresolved","source_fingerprint":"7ea794c4cd79245df5d1f90daf0e9daf4d3eea6debfd0d927a6fdb4a9d274c8d","unstructured":"unresolved"} */ /// Non-secret source class (`application_default_credentials` or `environment`).
    pub credential_source: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"identity_access","decisions":{"direct_pii":[910,2260],"linkable_pii":[910,2260],"secret":[970,2170]},"ip":[0,1000],"pii":[20,990]},"rubric":"field-context-v5-semantic-choice","secret":"no","semantic_role":"unresolved","source_fingerprint":"61e58156ee5548b740c497c94ccf6693266d8598ef7ef5f5afea266c21e6e03a","unstructured":"no"} */ /// Whether enough credential material exists to attempt a provider request.
    pub credential_available: bool,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_5220","chunk_sha256":"2aa7f4cd332c9b6c3710284298fe2a4819b4de25de6bfd0c1d250eddc3543e63","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"credential","source_fingerprint":"69b5412634bf2d47e05220014388c307d100b31821fd3ede6b7bdfcdff561e03","unstructured":"no"} */ /// Whether the credential owner can refresh this credential without a subprocess.
    pub refreshable: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"identity_access","ip":[0,1000],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6d59696696b92c3226e5f590a0cd1538f57ddd9b8234f43df9cc4eec6cf3221a","unstructured":"yes"} */ /// OAuth scopes requested from the native credential owner.
    #[serde(default)]
    pub scopes: Vec<String>,
}

/// Locally observed usage for one provider model.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-opdbus-exact-json-schema" = true))]
pub struct LocalModelUsage {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"application_component","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"fa4f6241e6aa421f8ecc221e1cac5a4c2f25ed557376ccee352665b5039df2ad","unstructured":"no"} */ pub requests: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"application_component","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"0a696f2613fe9e2cea76320eb957bb5e247e7e9a67a89ab99604414cfcfc2eb4","unstructured":"no"} */ pub prompt_tokens: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"application_component","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"2d3abdddda239b61755d075a7741d041cb0d2302cf7636aba9bb1cb07f516267","unstructured":"no"} */ pub completion_tokens: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"application_component","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"9bb58e28a86baac71589ac5656be881188c792bd70b9859b516aa1afe3d57322","unstructured":"no"} */ pub total_tokens: u64,
}

/// Durable usage report derived only from successful provider responses.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-opdbus-exact-json-schema" = true))]
pub struct LocalUsageReport {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"application_component","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5518729a141b33127c24aa53f002f6864c3283c396cdde1dc2fa405d472dcb86","unstructured":"yes"} */ pub source: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"application_component","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"fc2ac0348516e6f2365c5e7334938d7b2fbd08d963a3b9d19cd997eea7ab2229","unstructured":"no"} */ pub requests: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":230,"context":"structural_metadata","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"8faa554e12489dbadc403feef70c05a8edc01dc26172ba8f7ccfb843a3197aad","unstructured":"no"} */ pub prompt_tokens: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":270,"context":"code_schema","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"b72a4b4b985d86635145153f137506f882fb0dc61c3f18d83f38e8615c77465c","unstructured":"no"} */ pub completion_tokens: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"application_component","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"8ed2bf1bad8ebf8b73ef064cd4803bd49bbe2feea14aa0c34deddd691ec0e8dd","unstructured":"no"} */ pub total_tokens: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"application_component","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"594970d569046245ee7995c10261d7b1ef913d18635633bd61f10c1bbd61ddb1","unstructured":"yes"} */ #[serde(default)]
    pub models: HashMap<String, LocalModelUsage>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"structural_metadata","ip":[0,1000],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"a6a47bc7be4f240be084b89f3685d15ad4e71da872719b6ee89d96bfe3003495","unstructured":"yes"} */ #[serde(default)]
    pub last_recorded_at: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct GetUsageReportInput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"workflow_operation","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c3820997cf15b65ffe7002e90a7dd5817ad3f5c5d74cf67947a64ef5f00dd5bd","unstructured":"yes"} */ /// Restrict the local response ledger to one exact model id.
    #[serde(default)]
    #[schemars(length(min = 1, max = 256), regex(pattern = "^[A-Za-z0-9._-]+$"))]
    pub model: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-opdbus-exact-json-schema" = true))]
pub struct ConfigureSafetyInput {
    /// Revision of the shared Antigravity runtime document; zero means absent.
    pub expected_revision: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"application_component","ip":[20,980],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"57e40b90cef32aa4b10bdbcc62c5d63effd85328a61bc95e2238aecff8accbbc","unstructured":"yes"} */ /// Complete Gemini `safetySettings` replacement applied to later requests.
    #[serde(default)]
    #[schemars(length(max = 16))]
    pub settings: Vec<SafetySetting>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-opdbus-exact-json-schema" = true))]
pub struct ConfigureSafetyOutput {
    pub revision: u64,
    pub settings: Vec<SafetySetting>,
}

/// Token usage counters.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.software.antigravity.token-tracking.schema@v1"))]
pub struct TokenTracking {
    /// Total input tokens consumed.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.antigravity.token-tracking.total-input@v1"))]
    pub total_input_tokens: i64,
    /// Total output tokens generated.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.antigravity.token-tracking.total-output@v1"))]
    pub total_output_tokens: i64,
    /// Total cached tokens used.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.antigravity.token-tracking.total-cached@v1"))]
    pub total_cached_tokens: i64,
    /// Total thinking tokens consumed.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.antigravity.token-tracking.total-thinking@v1"))]
    pub total_thinking_tokens: i64,
    /// Input tokens in the current session.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.antigravity.token-tracking.session-input@v1"))]
    pub session_input_tokens: i64,
    /// Output tokens in the current session.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.antigravity.token-tracking.session-output@v1"))]
    pub session_output_tokens: i64,
}

/// A single rate/quota limit bucket.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.software.antigravity.quota-limit.schema@v1"))]
pub struct QuotaLimit {
    /// Limit value, null when unlimited.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.antigravity.quota-limit.limit@v1"))]
    pub limit: Option<i64>,
    /// Tokens/requests already consumed.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.antigravity.quota-limit.used@v1"))]
    pub used: i64,
    /// Remaining tokens/requests, null when unlimited.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.antigravity.quota-limit.remaining@v1"))]
    pub remaining: Option<i64>,
}

/// Per-model quota limits.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.software.antigravity.model-quota.schema@v1"))]
// Preserve numeric formats and explicit nulls at each dynamically keyed record.
#[schemars(extend("x-opdbus-exact-json-schema" = true))]
pub struct ModelQuota {
    /// Requests per minute limit.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.antigravity.model-quota.requests-per-minute@v1"))]
    pub requests_per_minute: QuotaLimit,
    /// Tokens per minute limit.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.antigravity.model-quota.tokens-per-minute@v1"))]
    pub tokens_per_minute: QuotaLimit,
    /// Requests per day limit.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.antigravity.model-quota.requests-per-day@v1"))]
    pub requests_per_day: QuotaLimit,
}

/// Cost and billing tracking.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.software.antigravity.cost-tracking.schema@v1"))]
pub struct CostTracking {
    /// Billing currency.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.antigravity.cost-tracking.currency@v1"))]
    pub currency: String,
    /// Pricing model (e.g. pay_as_you_go).
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.antigravity.cost-tracking.pricing-model@v1"))]
    pub pricing_model: String,
    /// Total cost accrued.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.antigravity.cost-tracking.total@v1"))]
    pub total_cost: f64,
    /// Cost in the current session.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.antigravity.cost-tracking.session@v1"))]
    pub session_cost: f64,
    /// Billing account identifier.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "exp.service.antigravity.cost-tracking.billing-account@v1"))]
    pub billing_account: String,
}

/// Monitoring endpoints.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.software.antigravity.monitoring.schema@v1"))]
pub struct Monitoring {
    /// Metrics endpoint URL.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.service.antigravity.monitoring.metrics-endpoint@v1"))]
    pub metrics_endpoint: String,
    /// Whether Cloud Logging is enabled.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.antigravity.monitoring.logging-enabled@v1"))]
    pub logging_enabled: bool,
    /// Whether Cloud Trace is enabled.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.antigravity.monitoring.trace-enabled@v1"))]
    pub trace_enabled: bool,
}

/// Usage and quota state.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.software.antigravity.usage.schema@v1"))]
pub struct Usage {
    /// Token counters.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.antigravity.usage.token-tracking@v1"))]
    pub token_tracking: TokenTracking,
    /// Per-model quotas.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.antigravity.usage.quotas@v1"))]
    pub quotas: HashMap<String, ModelQuota>,
    /// Cost tracking.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.antigravity.usage.cost-tracking@v1"))]
    pub cost_tracking: CostTracking,
    /// Monitoring configuration.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.antigravity.usage.monitoring@v1"))]
    pub monitoring: Monitoring,
}

/// Vertex AI endpoint templates.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.software.antigravity.vertex-endpoints.schema@v1"))]
pub struct VertexEndpoints {
    /// Base URL.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.service.antigravity.vertex-endpoints.base-url@v1"))]
    pub base_url: String,
    /// Stream generate content URL template.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.service.antigravity.vertex-endpoints.stream-generate-content@v1"))]
    pub stream_generate_content: String,
    /// Predict URL template.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.service.antigravity.vertex-endpoints.predict@v1"))]
    pub predict: String,
    /// Count tokens URL template.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.service.antigravity.vertex-endpoints.count-tokens@v1"))]
    pub count_tokens: String,
    /// Batch prediction URL template.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.service.antigravity.vertex-endpoints.batch-predict@v1"))]
    pub batch_predict: String,
}

/// Generative Language API endpoint templates.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.software.antigravity.generative-language-endpoints.schema@v1"))]
pub struct GenerativeLanguageEndpoints {
    /// Base URL.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.service.antigravity.generative-language-endpoints.base-url@v1"))]
    pub base_url: String,
    /// Generate content URL template.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.service.antigravity.generative-language-endpoints.generate-content@v1"))]
    pub generate_content: String,
    /// Stream generate content URL template.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.service.antigravity.generative-language-endpoints.stream-generate-content@v1"))]
    pub stream_generate_content: String,
    /// Count tokens URL template.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.service.antigravity.generative-language-endpoints.count-tokens@v1"))]
    pub count_tokens: String,
}

/// OAuth bridge endpoint details.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.software.antigravity.oauth-bridge-endpoint.schema@v1"))]
pub struct OauthBridgeEndpoint {
    /// Bridge URL.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.service.antigravity.oauth-bridge-endpoint.url@v1"))]
    pub url: String,
    /// Health check URL.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.service.antigravity.oauth-bridge-endpoint.health-check@v1"))]
    pub health_check: String,
    /// Token refresh URL.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.service.antigravity.oauth-bridge-endpoint.token-refresh@v1"))]
    pub token_refresh: String,
    /// Endpoint status.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.antigravity.oauth-bridge-endpoint.status@v1"))]
    pub status: String,
}

/// Gemma API endpoint templates.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.software.antigravity.gemma-endpoints.schema@v1"))]
pub struct GemmaEndpoints {
    /// Base URL.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.service.antigravity.gemma-endpoints.base-url@v1"))]
    pub base_url: String,
    /// Generate URL template.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.service.antigravity.gemma-endpoints.generate@v1"))]
    pub generate: String,
}

/// Service endpoint collection.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.software.antigravity.endpoints.schema@v1"))]
pub struct Endpoints {
    /// Vertex AI endpoints.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.service.antigravity.endpoints.vertex-ai@v1"))]
    pub vertex_ai: VertexEndpoints,
    /// Generative Language API endpoints.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.service.antigravity.endpoints.generative-language@v1"))]
    pub generative_language_api: GenerativeLanguageEndpoints,
    /// OAuth bridge endpoint.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.service.antigravity.endpoints.oauth-bridge@v1"))]
    pub oauth_bridge: OauthBridgeEndpoint,
    /// Gemma API endpoints.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.service.antigravity.endpoints.gemma@v1"))]
    pub gemma_api: GemmaEndpoints,
}

fn default_llm_plugin() -> String {
    "threetched".to_string()
}

fn default_provider_route() -> String {
    "gemini".to_string()
}

/// Top-level Antigravity state containing only native observations and the
/// revisioned provider intent actually consumed by generation requests.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.software.plugin.antigravity.schema@v1"))]
#[schemars(extend("x-oscal-category" = "llm"))]
pub struct AntigravityState {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6f6347b5b7e228b7b10c588_structured-v3_13","chunk_sha256":"273d9c7a168f4ad35510ef614ecd4b748fd402ccb02176e9d4bc45bfac35609d","source_sha256":"206d505d3da9aa63f2445de4b0e2df017d82efe97ff9afdbf4e55c880b472553","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/src/content/rev4/resources/xml/FedRAMP_extensions.xml","version_id":"ver_f6f6347b5b7e228b7b10c588"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":880,"context":"application_component"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"observed_state","source_fingerprint":"afdb3709dad67eaa0fc501b1a5777f38c2391a4eaf962146b7174c60820895c5","unstructured":"yes"} */ /// Operational status.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.antigravity.status@v1"))]
    pub status: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_35f5eb891275eba8d69849ee_structured-v2_2390","chunk_sha256":"d1cb197101cccfa050d33e50ed6587ca4038a1d6fbdb0ca40f8bae4c6cf90de8","source_sha256":"9ada1f640b91072b96ffed1fd469cbef62fab4a4b53817088c603c2a7111f6ff","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_35f5eb891275eba8d69849ee"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":980,"context":"identity_access","pii":[450,540]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"credential","source_fingerprint":"7a3b61ddabd39df9208ed0c9e0cbe1b85958bd4afce5d4b195cce1144e242484","unstructured":"yes"} */ /// Sanitized native credential observation.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.service.antigravity.auth@v1"))]
    pub auth: AntigravityAuthStatus,
    /// Plugin that owns the model catalog (default threetched).
    #[serde(default = "default_llm_plugin")]
    #[schemars(
        description = "Catalog plugin Antigravity delegates to for Gemini models (default threetched).",
        example = &"threetched",
        extend("x-oscal-subid" = "mut.software.antigravity.llm-plugin@v1")
    )]
    pub llm_plugin: String,
    /// Provider route inside `llm_plugin` (default gemini).
    #[serde(default = "default_provider_route")]
    #[schemars(
        description = "Provider route on llm_plugin for the Gemini catalog (default gemini).",
        example = &"gemini",
        extend("x-oscal-subid" = "mut.software.antigravity.provider-route@v1")
    )]
    pub provider_route: String,
    /// Session-selected model id from the delegated catalog; empty = provider default.
    #[serde(default)]
    #[schemars(
        description = "Selected model id from the delegated catalog. Empty falls back to the provider default.",
        extend("x-oscal-subid" = "mut.software.antigravity.selected-model@v1")
    )]
    pub selected_model: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"application_component","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"78be479b0abba02c33169b5ccbf751cbb2630a5a7a1bcde20c4ef716e56e71db","unstructured":"yes"} */ /// Provider protocol selected in the shared runtime document.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.antigravity.provider@v1"))]
    pub provider: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"application_component","ip":[20,980],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"40c9f4adf0a98f06474258902555838aa12ea95aec00f9584c0a7677b66517ba","unstructured":"yes"} */ /// Provider base URL selected in the shared runtime document.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.antigravity.base-url@v1"))]
    pub base_url: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"application_component","ip":[30,980],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"3cd70c2ce664698a737e187392b9d9bf7c8ddc29bc72b1c188acb769a89fbfb2","unstructured":"yes"} */ /// Safety filter settings.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.service.antigravity.safety-settings@v1"))]
    pub safety_settings: Vec<SafetySetting>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"application_component","ip":[10,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"71205783d70c5f8840c48dd0d8acf9a22f4b88bf8c2c914419229f435db84ba5","unstructured":"yes"} */ /// Local response usage. This contains no provider quota or billing claim.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.service.antigravity.usage@v1"))]
    pub usage: LocalUsageReport,
}

pub struct AntigravityPlugin;

impl Default for AntigravityPlugin {
    fn default() -> Self {
        Self
    }
}

impl AntigravityPlugin {
    pub fn new() -> Self {
        Self
    }

    pub fn current_state() -> AntigravityState {
        AntigravityState {
            status: "unobserved".to_string(),
            auth: AntigravityAuthStatus::default(),
            llm_plugin: default_llm_plugin(),
            provider_route: default_provider_route(),
            selected_model: String::new(),
            provider: "gemini".to_string(),
            base_url: "https://generativelanguage.googleapis.com/v1beta".to_string(),
            safety_settings: Vec::new(),
            usage: LocalUsageReport {
                source: "local_provider_response_ledger".to_string(),
                ..Default::default()
            },
        }
    }
}

#[async_trait]
impl StatePlugin for AntigravityPlugin {
    fn name(&self) -> &str {
        "antigravity"
    }

    fn version(&self) -> &str {
        "3.0.0"
    }

    fn schema(&self) -> Option<PluginSchema> {
        let mut schema = antigravity_schema();
        super::common::llm_projection::rewrite_projection_subids_for_plugin(
            &mut schema,
            "antigravity",
        );
        super::common::oscal::ensure_category_metadata_fields(&mut schema);
        Some(schema.subsidiary(|capability| matches!(capability, "antigravity.read")))
    }

    async fn calculate_diff(&self, _current: &Value, _desired: &Value) -> Result<StateDiff> {
        anyhow::bail!("antigravity reconciliation has no authoritative provider backend")
    }

    async fn apply_state(&self, _diff: &StateDiff) -> Result<ApplyResult> {
        anyhow::bail!("antigravity apply has no authoritative provider backend")
    }

    async fn verify_state(&self, _desired: &Value) -> Result<bool> {
        anyhow::bail!("antigravity verification requires provider readback")
    }

    async fn create_checkpoint(&self) -> Result<Checkpoint> {
        anyhow::bail!("antigravity has no authoritative checkpoint owner")
    }

    async fn rollback(&self, _checkpoint: &Checkpoint) -> Result<()> {
        anyhow::bail!("antigravity has no authoritative rollback owner")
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

/// Canonical `antigravity` schema derived from [`AntigravityState`] via schemars.
pub(crate) fn antigravity_schema() -> PluginSchema {
    let root = serde_json::to_value(schemars::schema_for!(AntigravityState))
        .expect("schemars schema serializes to JSON");
    let mut schema = super::schemars_adapter::plugin_schema_from_json(
        "antigravity",
        "3.0.0",
        "Google Antigravity provider — sanitized native auth, applied safety policy, and local response usage; model catalog delegated to threetched",
        &root,
    );
    if let Ok(state) = simd_json::serde::to_owned_value(AntigravityPlugin::current_state()) {
        super::schemars_adapter::apply_state_defaults(&mut schema, &state);
        schema.example = Some(state);
    }

    use super::plugin_scaffold_helpers::method_decl_from_schemars_with_output;
    use op_state_store::SideEffect;

    #[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
    #[schemars(extend("x-opdbus-exact-json-schema" = true))]
    pub struct GetAuthStatusOutput {
        pub auth: AntigravityAuthStatus,
    }
    #[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
    #[schemars(extend("x-opdbus-exact-json-schema" = true))]
    pub struct GetUsageReportOutput {
        pub usage: LocalUsageReport,
    }

    // NOTE: no `chat` / `list_models` here by design — catalog and chat live on
    // llm_plugin (default threetched) via provider_route.
    schema.methods.insert(
        "get_auth_status".to_string(),
        method_decl_from_schemars_with_output::<
            super::plugin_scaffold_helpers::EmptyInput,
            GetAuthStatusOutput,
        >(
            "get_auth_status",
            SideEffect::Read,
            true,
            "antigravity.read",
            "obs.software.antigravity.auth.status@v1",
        ),
    );
    schema.methods.insert(
        "get_usage_report".to_string(),
        method_decl_from_schemars_with_output::<GetUsageReportInput, GetUsageReportOutput>(
            "get_usage_report",
            SideEffect::Read,
            true,
            "antigravity.read",
            "obs.software.antigravity.usage.report@v1",
        ),
    );
    schema.methods.insert(
        "configure_safety".to_string(),
        method_decl_from_schemars_with_output::<ConfigureSafetyInput, ConfigureSafetyOutput>(
            "configure_safety",
            SideEffect::Mutation,
            false,
            "antigravity.write",
            "mut.software.antigravity.safety.configure@v1",
        ),
    );

    schema.capabilities.insert(
        "antigravity.read".to_string(),
        op_state_store::CapabilityDecl {
            id: "antigravity.read".to_string(),
            description: "Grants native auth observation and local response-usage reporting."
                .to_string(),
        },
    );
    schema.capabilities.insert(
        "antigravity.write".to_string(),
        op_state_store::CapabilityDecl {
            id: "antigravity.write".to_string(),
            description: "Grants revisioned Gemini safety-policy replacement.".to_string(),
        },
    );

    schema
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state_plugins::common::oscal::validate_subid;
    use serde_json::Value as JVal;

    fn collect_subids(node: &JVal, out: &mut Vec<String>) {
        if let Some(subid) = node.get("x-oscal-subid").and_then(JVal::as_str) {
            out.push(subid.to_string());
        }
        if let Some(props) = node.get("properties").and_then(JVal::as_object) {
            for v in props.values() {
                collect_subids(v, out);
            }
        }
        if let Some(defs) = node
            .get("$defs")
            .or_else(|| node.get("definitions"))
            .and_then(JVal::as_object)
        {
            for v in defs.values() {
                collect_subids(v, out);
            }
        }
        if let Some(items) = node.get("items") {
            collect_subids(items, out);
        }
        if let Some(alternatives) = node
            .get("anyOf")
            .or_else(|| node.get("oneOf"))
            .and_then(JVal::as_array)
        {
            for v in alternatives {
                collect_subids(v, out);
            }
        }
    }

    #[test]
    fn schema_is_schemars_seeded_and_typed() {
        let schema = antigravity_schema();
        assert_eq!(schema.name, "antigravity");
        assert_eq!(schema.version, "3.0.0");
        assert!(schema.fields.contains_key("auth"));
        assert!(schema.fields.contains_key("llm_plugin"));
        assert!(schema.fields.contains_key("provider_route"));
        assert!(schema.fields.contains_key("selected_model"));
        assert!(schema.fields.contains_key("provider"));
        assert!(schema.fields.contains_key("base_url"));
        assert!(!schema.fields.contains_key("models"));
        assert!(!schema.methods.contains_key("list_models"));
    }

    #[test]
    fn state_schema_contains_only_native_or_durable_observations() {
        let schema = antigravity_schema();
        assert_eq!(AntigravityPlugin::new().version(), schema.version);
        for removed in ["project", "generation_config", "endpoints", "projection"] {
            assert!(
                !schema.fields.contains_key(removed),
                "stale field {removed}"
            );
        }
        let example = serde_json::to_value(schema.example.as_ref().unwrap()).unwrap();
        assert_eq!(example["usage"]["source"], "local_provider_response_ledger");
        assert!(example["usage"].get("quotas").is_none());
        assert!(example["usage"].get("cost_tracking").is_none());
        assert!(
            !serde_json::to_string(&example)
                .unwrap()
                .contains("billingAccounts")
        );
    }

    #[test]
    fn all_subids_are_valid() {
        let raw = serde_json::to_value(schemars::schema_for!(AntigravityState)).unwrap();
        let mut subids = Vec::new();
        collect_subids(&raw, &mut subids);
        assert!(
            !subids.is_empty(),
            "expected at least one x-oscal-subid in the derived schema"
        );
        for subid in subids {
            validate_subid(&subid).expect("invalid subid: {subid}");
        }
    }

    #[tokio::test]
    async fn generic_lifecycle_never_returns_a_false_receipt() {
        let plugin = AntigravityPlugin::new();
        let state = simd_json::json!({});
        assert!(plugin.calculate_diff(&state, &state).await.is_err());
        let diff = StateDiff {
            plugin: plugin.name().to_owned(),
            actions: vec![],
            metadata: op_state::DiffMetadata {
                timestamp: 0,
                current_hash: String::new(),
                desired_hash: String::new(),
            },
        };
        assert!(plugin.apply_state(&diff).await.is_err());
        assert!(plugin.verify_state(&state).await.is_err());
        assert!(plugin.create_checkpoint().await.is_err());
        let checkpoint = Checkpoint {
            id: "fixture".into(),
            plugin: plugin.name().into(),
            timestamp: 0,
            state_snapshot: state,
            backend_checkpoint: None,
        };
        assert!(plugin.rollback(&checkpoint).await.is_err());
        let capabilities = plugin.capabilities();
        assert!(!capabilities.supports_verification);
        assert!(!capabilities.supports_checkpoints);
        assert!(!capabilities.supports_rollback);
        assert!(!capabilities.atomic_operations);
    }
}

// Self-registration: the plugin registry discovers this via inventory
// (single source of the catalog; no central dispatch list).
inventory::submit! {
    crate::default_registry::PluginReg::new("antigravity", |_ctx| std::sync::Arc::new(AntigravityPlugin::new()))
}

// Source-owned Jev field context. Candidate classifications require review.
inventory::submit! {
    op_blob::field_context::PluginFieldContexts {
        plugin_id: "antigravity",
        contract_sha256: "52a520a48ffaf366f369e6268868d978366d78205abb6e3e660a74f8ae4295a3",
        annotations_json: r####"{
"group#3214fbe29c56c5cd401abf23e2fe9ec801640cc312da845f2dd41af7ef6e1647":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"application_component","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3214fbe29c56c5cd401abf23e2fe9ec801640cc312da845f2dd41af7ef6e1647","unstructured":"yes","targets":["method_input:configure_safety#/methods/configure_safety/args/$defs/SafetySetting/properties/category","method_result:configure_safety#/methods/configure_safety/returns/$defs/SafetySetting/properties/category","state#/fields/safety_settings/field_type/array/object/category"]},
"group#356a580cbf8500aa22c234be43e421a886a46c253563dac0938176d58524ec5f":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"application_component","ip":[10,1000],"pii":[0,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"356a580cbf8500aa22c234be43e421a886a46c253563dac0938176d58524ec5f","unstructured":"yes","targets":["method_input:configure_safety#/methods/configure_safety/args/$defs/SafetySetting/properties/threshold","method_result:configure_safety#/methods/configure_safety/returns/$defs/SafetySetting/properties/threshold","state#/fields/safety_settings/field_type/array/object/threshold"]},
"group#dcac300dc069de62e05098dc482ecf4dd1e5d6082773cbc59babe77488c91279":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_281d6a31c6061ee16378e499_structured-v3_11","chunk_sha256":"0fe817002a71792a71497db472354878af0bda45a9e9cd07e95c685c9ca163ac","source_sha256":"800ac0212d43c1b228e55e931ca31c2c25ee7ec7b9d1702a2973a64553458acf","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/internal_spec_documents/caching_spec.md","version_id":"ver_281d6a31c6061ee16378e499"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":990,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"credential","source_fingerprint":"dcac300dc069de62e05098dc482ecf4dd1e5d6082773cbc59babe77488c91279","unstructured":"unresolved","targets":["method_result:get_auth_status#/methods/get_auth_status/returns/$defs/AntigravityAuthStatus/properties/credential_type","state#/fields/auth/field_type/json_schema/properties/credential_type"]},
"group#7ea794c4cd79245df5d1f90daf0e9daf4d3eea6debfd0d927a6fdb4a9d274c8d":{"direct_pii":"no","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"identity_access","decisions":{"direct_pii":[950,2150],"linkable_pii":[950,2150],"secret":[960,2680]},"ip":[0,1000],"pii":[20,980]},"rubric":"field-context-v5-semantic-choice","secret":"no","semantic_role":"unresolved","source_fingerprint":"7ea794c4cd79245df5d1f90daf0e9daf4d3eea6debfd0d927a6fdb4a9d274c8d","unstructured":"unresolved","targets":["method_result:get_auth_status#/methods/get_auth_status/returns/$defs/AntigravityAuthStatus/properties/credential_source","state#/fields/auth/field_type/json_schema/properties/credential_source"]},
"group#61e58156ee5548b740c497c94ccf6693266d8598ef7ef5f5afea266c21e6e03a":{"direct_pii":"no","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"identity_access","decisions":{"direct_pii":[910,2260],"linkable_pii":[910,2260],"secret":[970,2170]},"ip":[0,1000],"pii":[20,990]},"rubric":"field-context-v5-semantic-choice","secret":"no","semantic_role":"unresolved","source_fingerprint":"61e58156ee5548b740c497c94ccf6693266d8598ef7ef5f5afea266c21e6e03a","unstructured":"no","targets":["method_result:get_auth_status#/methods/get_auth_status/returns/$defs/AntigravityAuthStatus/properties/credential_available","state#/fields/auth/field_type/json_schema/properties/credential_available"]},
"group#69b5412634bf2d47e05220014388c307d100b31821fd3ede6b7bdfcdff561e03":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_5220","chunk_sha256":"2aa7f4cd332c9b6c3710284298fe2a4819b4de25de6bfd0c1d250eddc3543e63","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"credential","source_fingerprint":"69b5412634bf2d47e05220014388c307d100b31821fd3ede6b7bdfcdff561e03","unstructured":"no","targets":["method_result:get_auth_status#/methods/get_auth_status/returns/$defs/AntigravityAuthStatus/properties/refreshable","state#/fields/auth/field_type/json_schema/properties/refreshable"]},
"group#6d59696696b92c3226e5f590a0cd1538f57ddd9b8234f43df9cc4eec6cf3221a":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"identity_access","ip":[0,1000],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6d59696696b92c3226e5f590a0cd1538f57ddd9b8234f43df9cc4eec6cf3221a","unstructured":"yes","targets":["method_result:get_auth_status#/methods/get_auth_status/returns/$defs/AntigravityAuthStatus/properties/scopes","state#/fields/auth/field_type/json_schema/properties/scopes"]},
"group#fa4f6241e6aa421f8ecc221e1cac5a4c2f25ed557376ccee352665b5039df2ad":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"application_component","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"fa4f6241e6aa421f8ecc221e1cac5a4c2f25ed557376ccee352665b5039df2ad","unstructured":"no","targets":["method_result:get_usage_report#/methods/get_usage_report/returns/$defs/LocalModelUsage/properties/requests","state#/fields/usage/field_type/json_schema/$defs/LocalModelUsage/properties/requests"]},
"group#0a696f2613fe9e2cea76320eb957bb5e247e7e9a67a89ab99604414cfcfc2eb4":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"application_component","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"0a696f2613fe9e2cea76320eb957bb5e247e7e9a67a89ab99604414cfcfc2eb4","unstructured":"no","targets":["method_result:get_usage_report#/methods/get_usage_report/returns/$defs/LocalModelUsage/properties/prompt_tokens","state#/fields/usage/field_type/json_schema/$defs/LocalModelUsage/properties/prompt_tokens"]},
"group#2d3abdddda239b61755d075a7741d041cb0d2302cf7636aba9bb1cb07f516267":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"application_component","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"2d3abdddda239b61755d075a7741d041cb0d2302cf7636aba9bb1cb07f516267","unstructured":"no","targets":["method_result:get_usage_report#/methods/get_usage_report/returns/$defs/LocalModelUsage/properties/completion_tokens","state#/fields/usage/field_type/json_schema/$defs/LocalModelUsage/properties/completion_tokens"]},
"group#9bb58e28a86baac71589ac5656be881188c792bd70b9859b516aa1afe3d57322":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"application_component","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"9bb58e28a86baac71589ac5656be881188c792bd70b9859b516aa1afe3d57322","unstructured":"no","targets":["method_result:get_usage_report#/methods/get_usage_report/returns/$defs/LocalModelUsage/properties/total_tokens","state#/fields/usage/field_type/json_schema/$defs/LocalModelUsage/properties/total_tokens"]},
"group#5518729a141b33127c24aa53f002f6864c3283c396cdde1dc2fa405d472dcb86":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"application_component","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5518729a141b33127c24aa53f002f6864c3283c396cdde1dc2fa405d472dcb86","unstructured":"yes","targets":["method_result:get_usage_report#/methods/get_usage_report/returns/$defs/LocalUsageReport/properties/source"]},
"group#fc2ac0348516e6f2365c5e7334938d7b2fbd08d963a3b9d19cd997eea7ab2229":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"application_component","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"fc2ac0348516e6f2365c5e7334938d7b2fbd08d963a3b9d19cd997eea7ab2229","unstructured":"no","targets":["method_result:get_usage_report#/methods/get_usage_report/returns/$defs/LocalUsageReport/properties/requests"]},
"group#8faa554e12489dbadc403feef70c05a8edc01dc26172ba8f7ccfb843a3197aad":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":230,"context":"structural_metadata","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"8faa554e12489dbadc403feef70c05a8edc01dc26172ba8f7ccfb843a3197aad","unstructured":"no","targets":["method_result:get_usage_report#/methods/get_usage_report/returns/$defs/LocalUsageReport/properties/prompt_tokens"]},
"group#b72a4b4b985d86635145153f137506f882fb0dc61c3f18d83f38e8615c77465c":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":270,"context":"code_schema","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"b72a4b4b985d86635145153f137506f882fb0dc61c3f18d83f38e8615c77465c","unstructured":"no","targets":["method_result:get_usage_report#/methods/get_usage_report/returns/$defs/LocalUsageReport/properties/completion_tokens"]},
"group#8ed2bf1bad8ebf8b73ef064cd4803bd49bbe2feea14aa0c34deddd691ec0e8dd":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"application_component","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"8ed2bf1bad8ebf8b73ef064cd4803bd49bbe2feea14aa0c34deddd691ec0e8dd","unstructured":"no","targets":["method_result:get_usage_report#/methods/get_usage_report/returns/$defs/LocalUsageReport/properties/total_tokens"]},
"group#594970d569046245ee7995c10261d7b1ef913d18635633bd61f10c1bbd61ddb1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"application_component","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"594970d569046245ee7995c10261d7b1ef913d18635633bd61f10c1bbd61ddb1","unstructured":"yes","targets":["method_result:get_usage_report#/methods/get_usage_report/returns/$defs/LocalUsageReport/properties/models"]},
"group#a6a47bc7be4f240be084b89f3685d15ad4e71da872719b6ee89d96bfe3003495":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"structural_metadata","ip":[0,1000],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"a6a47bc7be4f240be084b89f3685d15ad4e71da872719b6ee89d96bfe3003495","unstructured":"yes","targets":["method_result:get_usage_report#/methods/get_usage_report/returns/$defs/LocalUsageReport/properties/last_recorded_at"]},
"group#c3820997cf15b65ffe7002e90a7dd5817ad3f5c5d74cf67947a64ef5f00dd5bd":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"workflow_operation","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c3820997cf15b65ffe7002e90a7dd5817ad3f5c5d74cf67947a64ef5f00dd5bd","unstructured":"yes","targets":["method_input:get_usage_report#/methods/get_usage_report/args/properties/model"]},
"group#57e40b90cef32aa4b10bdbcc62c5d63effd85328a61bc95e2238aecff8accbbc":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"application_component","ip":[20,980],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"57e40b90cef32aa4b10bdbcc62c5d63effd85328a61bc95e2238aecff8accbbc","unstructured":"yes","targets":["method_input:configure_safety#/methods/configure_safety/args/properties/settings"]},
"group#afdb3709dad67eaa0fc501b1a5777f38c2391a4eaf962146b7174c60820895c5":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6f6347b5b7e228b7b10c588_structured-v3_13","chunk_sha256":"273d9c7a168f4ad35510ef614ecd4b748fd402ccb02176e9d4bc45bfac35609d","source_sha256":"206d505d3da9aa63f2445de4b0e2df017d82efe97ff9afdbf4e55c880b472553","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/src/content/rev4/resources/xml/FedRAMP_extensions.xml","version_id":"ver_f6f6347b5b7e228b7b10c588"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":880,"context":"application_component"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"observed_state","source_fingerprint":"afdb3709dad67eaa0fc501b1a5777f38c2391a4eaf962146b7174c60820895c5","unstructured":"yes","targets":["state#/fields/status"]},
"group#7a3b61ddabd39df9208ed0c9e0cbe1b85958bd4afce5d4b195cce1144e242484":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_35f5eb891275eba8d69849ee_structured-v2_2390","chunk_sha256":"d1cb197101cccfa050d33e50ed6587ca4038a1d6fbdb0ca40f8bae4c6cf90de8","source_sha256":"9ada1f640b91072b96ffed1fd469cbef62fab4a4b53817088c603c2a7111f6ff","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_35f5eb891275eba8d69849ee"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":980,"context":"identity_access","pii":[450,540]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"credential","source_fingerprint":"7a3b61ddabd39df9208ed0c9e0cbe1b85958bd4afce5d4b195cce1144e242484","unstructured":"yes","targets":["state#/fields/auth"]},
"group#78be479b0abba02c33169b5ccbf751cbb2630a5a7a1bcde20c4ef716e56e71db":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"application_component","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"78be479b0abba02c33169b5ccbf751cbb2630a5a7a1bcde20c4ef716e56e71db","unstructured":"yes","targets":["state#/fields/provider"]},
"group#40c9f4adf0a98f06474258902555838aa12ea95aec00f9584c0a7677b66517ba":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"application_component","ip":[20,980],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"40c9f4adf0a98f06474258902555838aa12ea95aec00f9584c0a7677b66517ba","unstructured":"yes","targets":["state#/fields/base_url"]},
"group#3cd70c2ce664698a737e187392b9d9bf7c8ddc29bc72b1c188acb769a89fbfb2":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"application_component","ip":[30,980],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"3cd70c2ce664698a737e187392b9d9bf7c8ddc29bc72b1c188acb769a89fbfb2","unstructured":"yes","targets":["state#/fields/safety_settings"]},
"group#71205783d70c5f8840c48dd0d8acf9a22f4b88bf8c2c914419229f435db84ba5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"application_component","ip":[10,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"71205783d70c5f8840c48dd0d8acf9a22f4b88bf8c2c914419229f435db84ba5","unstructured":"yes","targets":["state#/fields/usage"]},
"group#e72cc2ab520719ffea13e720e8e28af76408de8307d1a78e3194ef96547079c6":{"direct_pii":"no","domain":"audit","evidence":[{"chunk_id":"chk_ver_35f5eb891275eba8d69849ee_structured-v2_2390","chunk_sha256":"d1cb197101cccfa050d33e50ed6587ca4038a1d6fbdb0ca40f8bae4c6cf90de8","source_sha256":"9ada1f640b91072b96ffed1fd469cbef62fab4a4b53817088c603c2a7111f6ff","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_35f5eb891275eba8d69849ee"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"e72cc2ab520719ffea13e720e8e28af76408de8307d1a78e3194ef96547079c6","unstructured":"yes","targets":["state#/fields/actor_id"]},
"group#f0239fd949c0c0a040e4e7f91ab1b41f36d7629b5ede799062731aeabf31f65a":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"identity_access","ip":[10,990],"pii":[310,680]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f0239fd949c0c0a040e4e7f91ab1b41f36d7629b5ede799062731aeabf31f65a","unstructured":"yes","targets":["state#/fields/auth/field_type/json_schema"]},
"group#4ffbec4fc5964a36edbcea2ac3c9d32ff4cccfb7c98ac0aa444a35e1a9e36e24":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"identity_access","ip":[10,1000],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4ffbec4fc5964a36edbcea2ac3c9d32ff4cccfb7c98ac0aa444a35e1a9e36e24","unstructured":"yes","targets":["state#/fields/auth/field_type/json_schema/properties/scopes/items"]},
"group#72ff389754c246c39b563f1aeb7ef715a6b24b2a382260f16b98520d9b0f71a7":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"identity_access","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"72ff389754c246c39b563f1aeb7ef715a6b24b2a382260f16b98520d9b0f71a7","unstructured":"yes","targets":["state#/fields/capability_id"]},
"group#bf2444a3bc0f8cc24b6340d1856c241bbaa1a0204aa2f154717967b0ffcb3340":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"application_component","ip":[30,980],"pii":[10,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"bf2444a3bc0f8cc24b6340d1856c241bbaa1a0204aa2f154717967b0ffcb3340","unstructured":"yes","targets":["state#/fields/llm_plugin"]},
"group#8eda8f9505ddb2ce2b86dd06c115df7de6c80c904a54377d209eadc60c997489":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"application_component","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"8eda8f9505ddb2ce2b86dd06c115df7de6c80c904a54377d209eadc60c997489","unstructured":"yes","targets":["state#/fields/provider_route"]},
"group#34af3fe7a5c3f2441cd29eace2abfa521efacc8336683e566732bbb056f62ccc":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"application_component","ip":[20,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"34af3fe7a5c3f2441cd29eace2abfa521efacc8336683e566732bbb056f62ccc","unstructured":"yes","targets":["state#/fields/safety_settings/field_type/array"]},
"group#e91ef20c5078f1ea2b9148b02390d7c50290bf8cf24f26e7f62ca0114fa5395d":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"application_component","ip":[10,990],"pii":[10,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"e91ef20c5078f1ea2b9148b02390d7c50290bf8cf24f26e7f62ca0114fa5395d","unstructured":"yes","targets":["state#/fields/selected_model"]},
"group#b4a6704ced8075a637f3136df603f5cb4f89a785a75ffcdf3a555ea9581c12c6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"code_schema","ip":[40,980],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b4a6704ced8075a637f3136df603f5cb4f89a785a75ffcdf3a555ea9581c12c6","unstructured":"unresolved","targets":["state#/fields/usage/field_type/json_schema"]},
"group#bb369da89ad0e35e6ab29c1be593cf601956dcb632bc0db5e335ff12bb3c7ca6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"code_schema","ip":[20,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bb369da89ad0e35e6ab29c1be593cf601956dcb632bc0db5e335ff12bb3c7ca6","unstructured":"unresolved","targets":["method_result:get_usage_report#/methods/get_usage_report/returns/$defs/LocalModelUsage","state#/fields/usage/field_type/json_schema/$defs/LocalModelUsage"]},
"group#8d4f7dbf1e73103f1aa8b6ebe1410da4299cbb1e442ba69f112c5756e5185f04":{"direct_pii":"no","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":270,"context":"code_schema","decisions":{"direct_pii":[980,2100],"linkable_pii":[980,2100],"secret":[850,2150]},"ip":[0,1000],"pii":[10,990]},"rubric":"field-context-v5-semantic-choice","secret":"no","semantic_role":"measurement","source_fingerprint":"8d4f7dbf1e73103f1aa8b6ebe1410da4299cbb1e442ba69f112c5756e5185f04","unstructured":"no","targets":["state#/fields/usage/field_type/json_schema/properties/completion_tokens"]},
"group#2d7ed7bef3d79021119889827e4c341b5749002d4fcf2d4f2334ebd45fd1ebc9":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_648dd804ba66bded1ca50c03_structured-v3_19","chunk_sha256":"73581eb23297a61bca0235e52fd6289a64e746bec0b4e822ac99b4aa7faf516d","source_sha256":"ed28b68c8e56cc7d39f0c6076a5d7da3e8100fbe25abf5bb731120bd34f8817e","source_uri":"https://github.com/usnistgov/OSCAL/releases/download/v1.2.3/oscal_mapping_schema.json","version_id":"ver_648dd804ba66bded1ca50c03"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":300,"context":"code_schema"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"2d7ed7bef3d79021119889827e4c341b5749002d4fcf2d4f2334ebd45fd1ebc9","unstructured":"unresolved","targets":["state#/fields/usage/field_type/json_schema/properties/last_recorded_at"]},
"group#ee3d24bd592a799b2bbeba7e1804f3109e74d3131828646fbce5577e110e100f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"code_schema","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ee3d24bd592a799b2bbeba7e1804f3109e74d3131828646fbce5577e110e100f","unstructured":"yes","targets":["state#/fields/usage/field_type/json_schema/properties/models"]},
"group#1aa16791b8cc677580bb38dd17f4fcb29a2585e56fc0431ddc0e2899d35a1f55":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"code_schema","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1aa16791b8cc677580bb38dd17f4fcb29a2585e56fc0431ddc0e2899d35a1f55","unstructured":"yes","targets":["state#/fields/usage/field_type/json_schema/properties/models/additionalProperties"]},
"group#67dd8275e63c25cf1b6ac85c2c71482fad33fba377196c00685489349f9ba7e9":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"application_component","decisions":{"secret":[800,2010]},"ip":[0,1000],"pii":[10,990]},"rubric":"field-context-v5-semantic-choice","secret":"no","semantic_role":"measurement","source_fingerprint":"67dd8275e63c25cf1b6ac85c2c71482fad33fba377196c00685489349f9ba7e9","unstructured":"no","targets":["state#/fields/usage/field_type/json_schema/properties/prompt_tokens"]},
"group#aa5cf782d9e94b9d6b2e326143213b4d2d964588e47860e5f76d5615b9c097fe":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"application_component","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"aa5cf782d9e94b9d6b2e326143213b4d2d964588e47860e5f76d5615b9c097fe","unstructured":"no","targets":["state#/fields/usage/field_type/json_schema/properties/requests"]},
"group#02fe78539e31c25bf2022cf40d18adc90481710c6150edfcb3d1b147ececd0af":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"structural_metadata","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"02fe78539e31c25bf2022cf40d18adc90481710c6150edfcb3d1b147ececd0af","unstructured":"yes","targets":["state#/fields/usage/field_type/json_schema/properties/source"]},
"group#9cb70067c04529128622daabd5febc65f5cd9e6cbcac900d6c54cfd114846cc4":{"direct_pii":"no","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"structural_metadata","decisions":{"direct_pii":[960,2080],"linkable_pii":[960,2080]},"ip":[0,1000],"pii":[10,990]},"rubric":"field-context-v5-semantic-choice","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"9cb70067c04529128622daabd5febc65f5cd9e6cbcac900d6c54cfd114846cc4","unstructured":"no","targets":["state#/fields/usage/field_type/json_schema/properties/total_tokens"]},
"group#88c28db3311653cec199a0da2fd6446d6c961f9efe6490ef08d7a80f0bec5432":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"workflow_operation","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"88c28db3311653cec199a0da2fd6446d6c961f9efe6490ef08d7a80f0bec5432","unstructured":"yes","targets":["method_input:configure_safety#/methods/configure_safety/args"]},
"group#95e5115fabe579b6c1de23ea55e92d212ebe692d6c25405c7a3d9cb867fb4389":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"code_schema","ip":[20,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"95e5115fabe579b6c1de23ea55e92d212ebe692d6c25405c7a3d9cb867fb4389","unstructured":"yes","targets":["method_input:configure_safety#/methods/configure_safety/args/$defs/SafetySetting","method_result:configure_safety#/methods/configure_safety/returns/$defs/SafetySetting"]},
"group#bcfb94c12373ef1b2f7d7c48dfbb9d950292ef8db5839eb0682b426fc448983f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"structural_metadata","ip":[0,1000],"pii":[0,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bcfb94c12373ef1b2f7d7c48dfbb9d950292ef8db5839eb0682b426fc448983f","unstructured":"no","targets":["method_input:configure_safety#/methods/configure_safety/args/properties/expected_revision"]},
"group#b1beebb2b0b889c0ff409364a2fd6f4bb6f82c15cda2cbce41484abf24593450":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":240,"context":"code_schema","ip":[20,980],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b1beebb2b0b889c0ff409364a2fd6f4bb6f82c15cda2cbce41484abf24593450","unstructured":"unresolved","targets":["method_input:configure_safety#/methods/configure_safety/args/properties/settings/items"]},
"group#19e6582babcd6d7b9b44b5fb5f337cdd41257e7f58d48f52dbde6f896c4a0d29":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"code_schema","ip":[20,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"19e6582babcd6d7b9b44b5fb5f337cdd41257e7f58d48f52dbde6f896c4a0d29","unstructured":"yes","targets":["method_result:configure_safety#/methods/configure_safety/returns"]},
"group#8806f88067f3c07257adac21afc15bb2affd6508cc0896768acc7ef3399a94c5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"structural_metadata","ip":[0,1000],"pii":[10,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8806f88067f3c07257adac21afc15bb2affd6508cc0896768acc7ef3399a94c5","unstructured":"no","targets":["method_result:configure_safety#/methods/configure_safety/returns/properties/revision"]},
"group#02774352c5ec6cbf20fe4ff623a1545bd959f255939e93a377ab277963d26437":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"compliance_audit","ip":[20,980],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"02774352c5ec6cbf20fe4ff623a1545bd959f255939e93a377ab277963d26437","unstructured":"yes","targets":["method_result:configure_safety#/methods/configure_safety/returns/properties/settings"]},
"group#b0d9d6dc7a6338affc5ca68be54cea533f00e8fc2ca75e47befbb978fad10226":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"structural_metadata","ip":[20,980],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b0d9d6dc7a6338affc5ca68be54cea533f00e8fc2ca75e47befbb978fad10226","unstructured":"unresolved","targets":["method_result:configure_safety#/methods/configure_safety/returns/properties/settings/items"]},
"group#ae2b6dcf518f2698e33feb6df1036c2f24d32ef5b11f550531e7cc7eff4bf759":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":260,"context":"code_schema","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ae2b6dcf518f2698e33feb6df1036c2f24d32ef5b11f550531e7cc7eff4bf759","unstructured":"yes","targets":["method_input:get_auth_status#/methods/get_auth_status/args"]},
"group#559f63fc46b17d218cee943547f1a92f5a959091d37f275e32359ba566e96dcf":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"identity_access","ip":[10,990],"pii":[210,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"559f63fc46b17d218cee943547f1a92f5a959091d37f275e32359ba566e96dcf","unstructured":"yes","targets":["method_result:get_auth_status#/methods/get_auth_status/returns"]},
"group#64cea5b38f859fbf015a32c1f0d672fb31a84e2e235332d7a86fce89989ca789":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"identity_access","ip":[10,990],"pii":[210,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"64cea5b38f859fbf015a32c1f0d672fb31a84e2e235332d7a86fce89989ca789","unstructured":"unresolved","targets":["method_result:get_auth_status#/methods/get_auth_status/returns/$defs/AntigravityAuthStatus"]},
"group#f1154acf95ed9e14de40a8ec55ce3a3bebf046b8d6e79077e1f7e2204a27a5e9":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"identity_access","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"f1154acf95ed9e14de40a8ec55ce3a3bebf046b8d6e79077e1f7e2204a27a5e9","unstructured":"yes","targets":["method_result:get_auth_status#/methods/get_auth_status/returns/$defs/AntigravityAuthStatus/properties/scopes/items"]},
"group#0eea69d46bf71d1903db081ca855b01cbfe812b4f6b46632f4638b382063b29b":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"identity_access","ip":[0,1000],"pii":[220,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0eea69d46bf71d1903db081ca855b01cbfe812b4f6b46632f4638b382063b29b","unstructured":"unresolved","targets":["method_result:get_auth_status#/methods/get_auth_status/returns/properties/auth"]},
"group#5b6f986e11bdbd07aeb2ec3b0d0872c03727f1d67bbf2536055d213bc5f3a2e4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"code_schema","ip":[20,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5b6f986e11bdbd07aeb2ec3b0d0872c03727f1d67bbf2536055d213bc5f3a2e4","unstructured":"yes","targets":["method_input:get_usage_report#/methods/get_usage_report/args"]},
"group#ab697c49adc922e8fa8f500c0f17750c3a3aaac179e705bed55d6269ee2b55c0":{"direct_pii":"unresolved","domain":"observability","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"code_schema","ip":[20,980],"pii":[160,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ab697c49adc922e8fa8f500c0f17750c3a3aaac179e705bed55d6269ee2b55c0","unstructured":"yes","targets":["method_result:get_usage_report#/methods/get_usage_report/returns"]},
"group#7177c802b25037d1f44491cc9939ac9ca1ceee936538f7ee2b4406a7a67ab6c2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"code_schema","ip":[20,980],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7177c802b25037d1f44491cc9939ac9ca1ceee936538f7ee2b4406a7a67ab6c2","unstructured":"unresolved","targets":["method_result:get_usage_report#/methods/get_usage_report/returns/$defs/LocalUsageReport"]},
"group#0360c49d2cae385708996a19fe82d47499f1caf4b227df5ed6fdc7cd9b321734":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"code_schema","ip":[30,970],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0360c49d2cae385708996a19fe82d47499f1caf4b227df5ed6fdc7cd9b321734","unstructured":"yes","targets":["method_result:get_usage_report#/methods/get_usage_report/returns/$defs/LocalUsageReport/properties/models/additionalProperties"]},
"group#7d46e4dc6bc5b7f6d63abf8f6eb120850d2e61ad3864853d2b1b3c71bd2cfa26":{"direct_pii":"unresolved","domain":"observability","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"code_schema","ip":[20,990],"pii":[140,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7d46e4dc6bc5b7f6d63abf8f6eb120850d2e61ad3864853d2b1b3c71bd2cfa26","unstructured":"unresolved","targets":["method_result:get_usage_report#/methods/get_usage_report/returns/properties/usage"]}
}"####,
    }
}
// End source-owned Jev field context.
