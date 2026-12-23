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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"df81f12c43a335495dd60da8ae2a2b8d0ff14eb6b499d0d49b6df2f563d413da","unstructured":"yes"} */ /// Harm category.
    #[serde(default)]
    #[schemars(
        regex(pattern = "^HARM_CATEGORY_(UNSPECIFIED|HARASSMENT|HATE_SPEECH|SEXUALLY_EXPLICIT|DANGEROUS_CONTENT|CIVIC_INTEGRITY)$"),
        extend("x-oscal-subid" = "obs.software.antigravity.safety-setting.category@v1")
    )]
    pub category: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5396704c23a9efff4783ac08d5ff6cf4da8e785124a8de717e668ec5e5e88095","unstructured":"yes"} */ /// Default blocking threshold.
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
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_281d6a31c6061ee16378e499_structured-v3_11","chunk_sha256":"0fe817002a71792a71497db472354878af0bda45a9e9cd07e95c685c9ca163ac","source_sha256":"800ac0212d43c1b228e55e931ca31c2c25ee7ec7b9d1702a2973a64553458acf","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/internal_spec_documents/caching_spec.md","version_id":"ver_281d6a31c6061ee16378e499"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"credential","source_fingerprint":"6e1b906222acad69bcc628ead86b3f75dbd4b525a3ad1599a899056d5d968022","unstructured":"unresolved"} */ /// Native credential kind (`authorized_user`, `service_account`, `api_key`, or `none`).
    pub credential_type: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c26d3a8168648f953870b190ada40ba2da7fb0d8b0c2fc0a3477f9048d55c23f","unstructured":"unresolved"} */ /// Non-secret source class (`application_default_credentials` or `environment`).
    pub credential_source: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bc11f3294336c8f14d27918c3cf4d4e1f56addd0e0932a8386e5115aa42ca61c","unstructured":"no"} */ /// Whether enough credential material exists to attempt a provider request.
    pub credential_available: bool,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_5220","chunk_sha256":"2aa7f4cd332c9b6c3710284298fe2a4819b4de25de6bfd0c1d250eddc3543e63","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"credential","source_fingerprint":"69b5412634bf2d47e05220014388c307d100b31821fd3ede6b7bdfcdff561e03","unstructured":"no"} */ /// Whether the credential owner can refresh this credential without a subprocess.
    pub refreshable: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6f431af797bc6f71c7a9edaac5b7f59df6ab301038133fe4053d238f12c1158e","unstructured":"yes"} */ /// OAuth scopes requested from the native credential owner.
    #[serde(default)]
    pub scopes: Vec<String>,
}

/// Locally observed usage for one provider model.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-opdbus-exact-json-schema" = true))]
pub struct LocalModelUsage {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"e0663f33740e150d3c2a127308d014d3a87e7f36b729abae9e2f67f998f895fd","unstructured":"no"} */ pub requests: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"127842f426b0904e0eaa79d69d5a6ca34b0a4b39e3aa033d82fd3b59dbba4019","unstructured":"no"} */ pub prompt_tokens: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"8fbbe6af323cb62fcd917bb89d4e8d54b672f7ddf075530588477d1030fdcc8a","unstructured":"no"} */ pub completion_tokens: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"805969bef3d0337259cdbe3b0636ef46fa0e76055f5eb66d722b156840ff5cb3","unstructured":"no"} */ pub total_tokens: u64,
}

/// Durable usage report derived only from successful provider responses.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-opdbus-exact-json-schema" = true))]
pub struct LocalUsageReport {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5536d5461623574cd6b2f83bfbbd072f13d85e856e26eb9866f27f6c20083ffd","unstructured":"yes"} */ pub source: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"a3bc7659ae33a1d0780c3c7b2003c27e1173fb389ce3cffb15e82f2d3ca3be82","unstructured":"no"} */ pub requests: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"6e940be7d4829a0f285c4dee3c12599eff997b5fce8e4c553b8a0eac4f8acec9","unstructured":"no"} */ pub prompt_tokens: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"03903ed50a63f7d69d32e876e6c2d3d89fd159765a889d02c205fca3f7413f5d","unstructured":"no"} */ pub completion_tokens: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"bfcfb4795023d1fa07d810c034b9020244b783b00bad81623759766a17313973","unstructured":"no"} */ pub total_tokens: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"81abcebcb64a2eb7bdd117626a1728d39c51459aa781b609380d58384103094a","unstructured":"yes"} */ #[serde(default)]
    pub models: HashMap<String, LocalModelUsage>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"d7d29bc42ec780ef015f4084540a9ee1f62df67cc30df5e6538e89bdef14b4c9","unstructured":"yes"} */ #[serde(default)]
    pub last_recorded_at: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct GetUsageReportInput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b89679a957cfe98bf5257a69deb7fc4e8d28e8f7f51fd697decb8f37cf31a53b","unstructured":"yes"} */ /// Restrict the local response ledger to one exact model id.
    #[serde(default)]
    #[schemars(length(min = 1, max = 256), regex(pattern = "^[A-Za-z0-9._-]+$"))]
    pub model: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-opdbus-exact-json-schema" = true))]
pub struct ConfigureSafetyInput {
    /// Revision of the shared Antigravity runtime document; zero means absent.
    pub expected_revision: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"152253f67b82bfa27e6b524ef1020add08fcc2994c7ebc6193dfc00ac15ff07a","unstructured":"yes"} */ /// Complete Gemini `safetySettings` replacement applied to later requests.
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
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6f6347b5b7e228b7b10c588_structured-v3_13","chunk_sha256":"273d9c7a168f4ad35510ef614ecd4b748fd402ccb02176e9d4bc45bfac35609d","source_sha256":"206d505d3da9aa63f2445de4b0e2df017d82efe97ff9afdbf4e55c880b472553","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/src/content/rev4/resources/xml/FedRAMP_extensions.xml","version_id":"ver_f6f6347b5b7e228b7b10c588"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"observed_state","source_fingerprint":"c06e0f2a6e79b512161ca3dfd5af5d3bb1203fcb490fc95f55c76e98553d3941","unstructured":"yes"} */ /// Operational status.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.antigravity.status@v1"))]
    pub status: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_35f5eb891275eba8d69849ee_structured-v2_2390","chunk_sha256":"d1cb197101cccfa050d33e50ed6587ca4038a1d6fbdb0ca40f8bae4c6cf90de8","source_sha256":"9ada1f640b91072b96ffed1fd469cbef62fab4a4b53817088c603c2a7111f6ff","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_35f5eb891275eba8d69849ee"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"credential","source_fingerprint":"5c379ae514c9e87e5a78ed7cff6f68b4e7f5fb80f3e6d348a96d758a9fb848f5","unstructured":"yes"} */ /// Sanitized native credential observation.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"04c3113eca341f8e7dd5830b936c6d73dbca7337773ff444b75147756b1decbd","unstructured":"yes"} */ /// Provider protocol selected in the shared runtime document.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.antigravity.provider@v1"))]
    pub provider: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"46d024aad52b55aa4a9d852cf42871bb45c13c0fc75f8795185e89be6499e935","unstructured":"yes"} */ /// Provider base URL selected in the shared runtime document.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.antigravity.base-url@v1"))]
    pub base_url: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"fe27865f16557fd7cd44882ddd0c9571749dabb5c2a7d370efc55d46709916ff","unstructured":"yes"} */ /// Safety filter settings.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.service.antigravity.safety-settings@v1"))]
    pub safety_settings: Vec<SafetySetting>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b89ef5bafe782baa00bc6fb67668dd20de4c8a7c88ab48e34ed6d828895d4280","unstructured":"yes"} */ /// Local response usage. This contains no provider quota or billing claim.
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
"group#df81f12c43a335495dd60da8ae2a2b8d0ff14eb6b499d0d49b6df2f563d413da":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"df81f12c43a335495dd60da8ae2a2b8d0ff14eb6b499d0d49b6df2f563d413da","unstructured":"yes","targets":["method_input:configure_safety#/methods/configure_safety/args/$defs/SafetySetting/properties/category","method_result:configure_safety#/methods/configure_safety/returns/$defs/SafetySetting/properties/category","state#/fields/safety_settings/field_type/array/object/category"]},
"group#5396704c23a9efff4783ac08d5ff6cf4da8e785124a8de717e668ec5e5e88095":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5396704c23a9efff4783ac08d5ff6cf4da8e785124a8de717e668ec5e5e88095","unstructured":"yes","targets":["method_input:configure_safety#/methods/configure_safety/args/$defs/SafetySetting/properties/threshold","method_result:configure_safety#/methods/configure_safety/returns/$defs/SafetySetting/properties/threshold","state#/fields/safety_settings/field_type/array/object/threshold"]},
"group#6e1b906222acad69bcc628ead86b3f75dbd4b525a3ad1599a899056d5d968022":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_281d6a31c6061ee16378e499_structured-v3_11","chunk_sha256":"0fe817002a71792a71497db472354878af0bda45a9e9cd07e95c685c9ca163ac","source_sha256":"800ac0212d43c1b228e55e931ca31c2c25ee7ec7b9d1702a2973a64553458acf","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/internal_spec_documents/caching_spec.md","version_id":"ver_281d6a31c6061ee16378e499"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"credential","source_fingerprint":"6e1b906222acad69bcc628ead86b3f75dbd4b525a3ad1599a899056d5d968022","unstructured":"unresolved","targets":["method_result:get_auth_status#/methods/get_auth_status/returns/$defs/AntigravityAuthStatus/properties/credential_type","state#/fields/auth/field_type/json_schema/properties/credential_type"]},
"group#c26d3a8168648f953870b190ada40ba2da7fb0d8b0c2fc0a3477f9048d55c23f":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c26d3a8168648f953870b190ada40ba2da7fb0d8b0c2fc0a3477f9048d55c23f","unstructured":"unresolved","targets":["method_result:get_auth_status#/methods/get_auth_status/returns/$defs/AntigravityAuthStatus/properties/credential_source","state#/fields/auth/field_type/json_schema/properties/credential_source"]},
"group#bc11f3294336c8f14d27918c3cf4d4e1f56addd0e0932a8386e5115aa42ca61c":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bc11f3294336c8f14d27918c3cf4d4e1f56addd0e0932a8386e5115aa42ca61c","unstructured":"no","targets":["method_result:get_auth_status#/methods/get_auth_status/returns/$defs/AntigravityAuthStatus/properties/credential_available","state#/fields/auth/field_type/json_schema/properties/credential_available"]},
"group#69b5412634bf2d47e05220014388c307d100b31821fd3ede6b7bdfcdff561e03":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_5220","chunk_sha256":"2aa7f4cd332c9b6c3710284298fe2a4819b4de25de6bfd0c1d250eddc3543e63","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"credential","source_fingerprint":"69b5412634bf2d47e05220014388c307d100b31821fd3ede6b7bdfcdff561e03","unstructured":"no","targets":["method_result:get_auth_status#/methods/get_auth_status/returns/$defs/AntigravityAuthStatus/properties/refreshable","state#/fields/auth/field_type/json_schema/properties/refreshable"]},
"group#6f431af797bc6f71c7a9edaac5b7f59df6ab301038133fe4053d238f12c1158e":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6f431af797bc6f71c7a9edaac5b7f59df6ab301038133fe4053d238f12c1158e","unstructured":"yes","targets":["method_result:get_auth_status#/methods/get_auth_status/returns/$defs/AntigravityAuthStatus/properties/scopes","state#/fields/auth/field_type/json_schema/properties/scopes"]},
"group#e0663f33740e150d3c2a127308d014d3a87e7f36b729abae9e2f67f998f895fd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"e0663f33740e150d3c2a127308d014d3a87e7f36b729abae9e2f67f998f895fd","unstructured":"no","targets":["method_result:get_usage_report#/methods/get_usage_report/returns/$defs/LocalModelUsage/properties/requests","state#/fields/usage/field_type/json_schema/$defs/LocalModelUsage/properties/requests"]},
"group#127842f426b0904e0eaa79d69d5a6ca34b0a4b39e3aa033d82fd3b59dbba4019":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"127842f426b0904e0eaa79d69d5a6ca34b0a4b39e3aa033d82fd3b59dbba4019","unstructured":"no","targets":["method_result:get_usage_report#/methods/get_usage_report/returns/$defs/LocalModelUsage/properties/prompt_tokens","state#/fields/usage/field_type/json_schema/$defs/LocalModelUsage/properties/prompt_tokens"]},
"group#8fbbe6af323cb62fcd917bb89d4e8d54b672f7ddf075530588477d1030fdcc8a":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"8fbbe6af323cb62fcd917bb89d4e8d54b672f7ddf075530588477d1030fdcc8a","unstructured":"no","targets":["method_result:get_usage_report#/methods/get_usage_report/returns/$defs/LocalModelUsage/properties/completion_tokens","state#/fields/usage/field_type/json_schema/$defs/LocalModelUsage/properties/completion_tokens"]},
"group#805969bef3d0337259cdbe3b0636ef46fa0e76055f5eb66d722b156840ff5cb3":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"805969bef3d0337259cdbe3b0636ef46fa0e76055f5eb66d722b156840ff5cb3","unstructured":"no","targets":["method_result:get_usage_report#/methods/get_usage_report/returns/$defs/LocalModelUsage/properties/total_tokens","state#/fields/usage/field_type/json_schema/$defs/LocalModelUsage/properties/total_tokens"]},
"group#5536d5461623574cd6b2f83bfbbd072f13d85e856e26eb9866f27f6c20083ffd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5536d5461623574cd6b2f83bfbbd072f13d85e856e26eb9866f27f6c20083ffd","unstructured":"yes","targets":["method_result:get_usage_report#/methods/get_usage_report/returns/$defs/LocalUsageReport/properties/source"]},
"group#a3bc7659ae33a1d0780c3c7b2003c27e1173fb389ce3cffb15e82f2d3ca3be82":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"a3bc7659ae33a1d0780c3c7b2003c27e1173fb389ce3cffb15e82f2d3ca3be82","unstructured":"no","targets":["method_result:get_usage_report#/methods/get_usage_report/returns/$defs/LocalUsageReport/properties/requests"]},
"group#6e940be7d4829a0f285c4dee3c12599eff997b5fce8e4c553b8a0eac4f8acec9":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"6e940be7d4829a0f285c4dee3c12599eff997b5fce8e4c553b8a0eac4f8acec9","unstructured":"no","targets":["method_result:get_usage_report#/methods/get_usage_report/returns/$defs/LocalUsageReport/properties/prompt_tokens"]},
"group#03903ed50a63f7d69d32e876e6c2d3d89fd159765a889d02c205fca3f7413f5d":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"03903ed50a63f7d69d32e876e6c2d3d89fd159765a889d02c205fca3f7413f5d","unstructured":"no","targets":["method_result:get_usage_report#/methods/get_usage_report/returns/$defs/LocalUsageReport/properties/completion_tokens"]},
"group#bfcfb4795023d1fa07d810c034b9020244b783b00bad81623759766a17313973":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"bfcfb4795023d1fa07d810c034b9020244b783b00bad81623759766a17313973","unstructured":"no","targets":["method_result:get_usage_report#/methods/get_usage_report/returns/$defs/LocalUsageReport/properties/total_tokens"]},
"group#81abcebcb64a2eb7bdd117626a1728d39c51459aa781b609380d58384103094a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"81abcebcb64a2eb7bdd117626a1728d39c51459aa781b609380d58384103094a","unstructured":"yes","targets":["method_result:get_usage_report#/methods/get_usage_report/returns/$defs/LocalUsageReport/properties/models"]},
"group#d7d29bc42ec780ef015f4084540a9ee1f62df67cc30df5e6538e89bdef14b4c9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"d7d29bc42ec780ef015f4084540a9ee1f62df67cc30df5e6538e89bdef14b4c9","unstructured":"yes","targets":["method_result:get_usage_report#/methods/get_usage_report/returns/$defs/LocalUsageReport/properties/last_recorded_at"]},
"group#b89679a957cfe98bf5257a69deb7fc4e8d28e8f7f51fd697decb8f37cf31a53b":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b89679a957cfe98bf5257a69deb7fc4e8d28e8f7f51fd697decb8f37cf31a53b","unstructured":"yes","targets":["method_input:get_usage_report#/methods/get_usage_report/args/properties/model"]},
"group#152253f67b82bfa27e6b524ef1020add08fcc2994c7ebc6193dfc00ac15ff07a":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"152253f67b82bfa27e6b524ef1020add08fcc2994c7ebc6193dfc00ac15ff07a","unstructured":"yes","targets":["method_input:configure_safety#/methods/configure_safety/args/properties/settings"]},
"group#c06e0f2a6e79b512161ca3dfd5af5d3bb1203fcb490fc95f55c76e98553d3941":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6f6347b5b7e228b7b10c588_structured-v3_13","chunk_sha256":"273d9c7a168f4ad35510ef614ecd4b748fd402ccb02176e9d4bc45bfac35609d","source_sha256":"206d505d3da9aa63f2445de4b0e2df017d82efe97ff9afdbf4e55c880b472553","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/src/content/rev4/resources/xml/FedRAMP_extensions.xml","version_id":"ver_f6f6347b5b7e228b7b10c588"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"observed_state","source_fingerprint":"c06e0f2a6e79b512161ca3dfd5af5d3bb1203fcb490fc95f55c76e98553d3941","unstructured":"yes","targets":["state#/fields/status"]},
"group#5c379ae514c9e87e5a78ed7cff6f68b4e7f5fb80f3e6d348a96d758a9fb848f5":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_35f5eb891275eba8d69849ee_structured-v2_2390","chunk_sha256":"d1cb197101cccfa050d33e50ed6587ca4038a1d6fbdb0ca40f8bae4c6cf90de8","source_sha256":"9ada1f640b91072b96ffed1fd469cbef62fab4a4b53817088c603c2a7111f6ff","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_35f5eb891275eba8d69849ee"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"credential","source_fingerprint":"5c379ae514c9e87e5a78ed7cff6f68b4e7f5fb80f3e6d348a96d758a9fb848f5","unstructured":"yes","targets":["state#/fields/auth"]},
"group#04c3113eca341f8e7dd5830b936c6d73dbca7337773ff444b75147756b1decbd":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"04c3113eca341f8e7dd5830b936c6d73dbca7337773ff444b75147756b1decbd","unstructured":"yes","targets":["state#/fields/provider"]},
"group#46d024aad52b55aa4a9d852cf42871bb45c13c0fc75f8795185e89be6499e935":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"46d024aad52b55aa4a9d852cf42871bb45c13c0fc75f8795185e89be6499e935","unstructured":"yes","targets":["state#/fields/base_url"]},
"group#fe27865f16557fd7cd44882ddd0c9571749dabb5c2a7d370efc55d46709916ff":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"fe27865f16557fd7cd44882ddd0c9571749dabb5c2a7d370efc55d46709916ff","unstructured":"yes","targets":["state#/fields/safety_settings"]},
"group#b89ef5bafe782baa00bc6fb67668dd20de4c8a7c88ab48e34ed6d828895d4280":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b89ef5bafe782baa00bc6fb67668dd20de4c8a7c88ab48e34ed6d828895d4280","unstructured":"yes","targets":["state#/fields/usage"]},
"group#e72cc2ab520719ffea13e720e8e28af76408de8307d1a78e3194ef96547079c6":{"direct_pii":"no","domain":"audit","evidence":[{"chunk_id":"chk_ver_35f5eb891275eba8d69849ee_structured-v2_2390","chunk_sha256":"d1cb197101cccfa050d33e50ed6587ca4038a1d6fbdb0ca40f8bae4c6cf90de8","source_sha256":"9ada1f640b91072b96ffed1fd469cbef62fab4a4b53817088c603c2a7111f6ff","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_35f5eb891275eba8d69849ee"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"e72cc2ab520719ffea13e720e8e28af76408de8307d1a78e3194ef96547079c6","unstructured":"yes","targets":["state#/fields/actor_id"]},
"group#e8d50ec9d758635254ae9b5e8c7da43aad92c10508f3c931e77b39794a086fa8":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e8d50ec9d758635254ae9b5e8c7da43aad92c10508f3c931e77b39794a086fa8","unstructured":"yes","targets":["state#/fields/auth/field_type/json_schema"]},
"group#7e6ca819fb1daff7ea3762c4194aaa2a15a2661a8ea11acf51934ab445ac1205":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7e6ca819fb1daff7ea3762c4194aaa2a15a2661a8ea11acf51934ab445ac1205","unstructured":"yes","targets":["state#/fields/auth/field_type/json_schema/properties/scopes/items"]},
"group#fe8f91660a995adf66c39de0bd45b6b1d755247d6ce404d25b34c6bef848f36c":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fe8f91660a995adf66c39de0bd45b6b1d755247d6ce404d25b34c6bef848f36c","unstructured":"yes","targets":["state#/fields/capability_id"]},
"group#5a8a0fdaff0281cf74a1284048d0efc770ed0b44f09c2601d9b5d23e7cf56697":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"5a8a0fdaff0281cf74a1284048d0efc770ed0b44f09c2601d9b5d23e7cf56697","unstructured":"yes","targets":["state#/fields/llm_plugin"]},
"group#1c0aea016a29c930172bd6a4822a2b0556657ba717f3380bf7b851e990a160eb":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"1c0aea016a29c930172bd6a4822a2b0556657ba717f3380bf7b851e990a160eb","unstructured":"yes","targets":["state#/fields/provider_route"]},
"group#fe31d696ff12804c61acef93079b6046575149b0f731e3a0ad1a9e2589fc8aeb":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fe31d696ff12804c61acef93079b6046575149b0f731e3a0ad1a9e2589fc8aeb","unstructured":"yes","targets":["state#/fields/safety_settings/field_type/array"]},
"group#4ab71c1a1ed913dcc66aaeaf1377138017f0ba4d572be2bdd0c50abeaf3d2f46":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"4ab71c1a1ed913dcc66aaeaf1377138017f0ba4d572be2bdd0c50abeaf3d2f46","unstructured":"yes","targets":["state#/fields/selected_model"]},
"group#bbfd5d7fb42ae301ed7b4788e8bc3b1563997ee1d1ef5b22f0792730f55fea42":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bbfd5d7fb42ae301ed7b4788e8bc3b1563997ee1d1ef5b22f0792730f55fea42","unstructured":"unresolved","targets":["state#/fields/usage/field_type/json_schema"]},
"group#c89bb6630983df4a166700192f40ce40d68d98c812f5f15c3039c58dcce8cd3a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c89bb6630983df4a166700192f40ce40d68d98c812f5f15c3039c58dcce8cd3a","unstructured":"unresolved","targets":["method_result:get_usage_report#/methods/get_usage_report/returns/$defs/LocalModelUsage","state#/fields/usage/field_type/json_schema/$defs/LocalModelUsage"]},
"group#55277307ca1fa85db72e3968f59f85c8e03fb1b0f3170e14ce35e0e6a77be9e5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"55277307ca1fa85db72e3968f59f85c8e03fb1b0f3170e14ce35e0e6a77be9e5","unstructured":"no","targets":["state#/fields/usage/field_type/json_schema/properties/completion_tokens"]},
"group#cba9e66e1fab31d0f247b50cc2c9dc7474323fa949d1354fb3e1b3b11245f2ad":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_648dd804ba66bded1ca50c03_structured-v3_19","chunk_sha256":"73581eb23297a61bca0235e52fd6289a64e746bec0b4e822ac99b4aa7faf516d","source_sha256":"ed28b68c8e56cc7d39f0c6076a5d7da3e8100fbe25abf5bb731120bd34f8817e","source_uri":"https://github.com/usnistgov/OSCAL/releases/download/v1.2.3/oscal_mapping_schema.json","version_id":"ver_648dd804ba66bded1ca50c03"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"cba9e66e1fab31d0f247b50cc2c9dc7474323fa949d1354fb3e1b3b11245f2ad","unstructured":"unresolved","targets":["state#/fields/usage/field_type/json_schema/properties/last_recorded_at"]},
"group#2ce99e1f01747509d5fc8d1505e1d0cd871081da61b9bd1df96621fbac67ba76":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2ce99e1f01747509d5fc8d1505e1d0cd871081da61b9bd1df96621fbac67ba76","unstructured":"yes","targets":["state#/fields/usage/field_type/json_schema/properties/models"]},
"group#033ccc717ff23285c2cd6f96b43124f7244081a029b2eb09c2b6d9c7359340d4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"033ccc717ff23285c2cd6f96b43124f7244081a029b2eb09c2b6d9c7359340d4","unstructured":"yes","targets":["state#/fields/usage/field_type/json_schema/properties/models/additionalProperties"]},
"group#cda0f76405e5de9920171fee389948490bd16f615c10feeacaf4295954198c39":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"cda0f76405e5de9920171fee389948490bd16f615c10feeacaf4295954198c39","unstructured":"no","targets":["state#/fields/usage/field_type/json_schema/properties/prompt_tokens"]},
"group#54a1b412c648f3962e4b918d80ce69fc72493685c519c0db1f36daabe7b9552d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"54a1b412c648f3962e4b918d80ce69fc72493685c519c0db1f36daabe7b9552d","unstructured":"no","targets":["state#/fields/usage/field_type/json_schema/properties/requests"]},
"group#b36f374ad8b3ce911330842505fdcabf791aefb53401c60c8fb4c7c55d3eb5cc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b36f374ad8b3ce911330842505fdcabf791aefb53401c60c8fb4c7c55d3eb5cc","unstructured":"yes","targets":["state#/fields/usage/field_type/json_schema/properties/source"]},
"group#8ec936f6b28f65d12f801e60c8f48d80ad8cabbcce36f16b0b1100803402100c":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"8ec936f6b28f65d12f801e60c8f48d80ad8cabbcce36f16b0b1100803402100c","unstructured":"no","targets":["state#/fields/usage/field_type/json_schema/properties/total_tokens"]},
"group#f56f4cc362807fa2df6bb57cd48e6e4d0a25f546b1502472b1e84ce4ea282e46":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f56f4cc362807fa2df6bb57cd48e6e4d0a25f546b1502472b1e84ce4ea282e46","unstructured":"yes","targets":["method_input:configure_safety#/methods/configure_safety/args"]},
"group#f5e2bee617683d0bc9c2726006ce572ed871d3f4c63b53592f918f85fb6d16cb":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f5e2bee617683d0bc9c2726006ce572ed871d3f4c63b53592f918f85fb6d16cb","unstructured":"yes","targets":["method_input:configure_safety#/methods/configure_safety/args/$defs/SafetySetting","method_result:configure_safety#/methods/configure_safety/returns/$defs/SafetySetting"]},
"group#422f8994c1625ae6c9dd3a17441e5f29340ae7158398043f7cd9af18f41f8335":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"422f8994c1625ae6c9dd3a17441e5f29340ae7158398043f7cd9af18f41f8335","unstructured":"no","targets":["method_input:configure_safety#/methods/configure_safety/args/properties/expected_revision"]},
"group#2b33f22d0475d835925d18d08e110f0f1ffd820d261b3967d0d96b192629e13d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2b33f22d0475d835925d18d08e110f0f1ffd820d261b3967d0d96b192629e13d","unstructured":"unresolved","targets":["method_input:configure_safety#/methods/configure_safety/args/properties/settings/items"]},
"group#3e1d36b30d967c6ffb0bf7b647a62fcd1badf3cd3145740a27bc1a0249919cfe":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3e1d36b30d967c6ffb0bf7b647a62fcd1badf3cd3145740a27bc1a0249919cfe","unstructured":"yes","targets":["method_result:configure_safety#/methods/configure_safety/returns"]},
"group#ab53db49df9913e35df93f643eeda60630ccaf05e54cc694ecdbf4f82234a8ff":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ab53db49df9913e35df93f643eeda60630ccaf05e54cc694ecdbf4f82234a8ff","unstructured":"no","targets":["method_result:configure_safety#/methods/configure_safety/returns/properties/revision"]},
"group#cd5b7d5ba3ce2469629a70ae5c68d0074dc532d577504942c1080b4bcfc54a87":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cd5b7d5ba3ce2469629a70ae5c68d0074dc532d577504942c1080b4bcfc54a87","unstructured":"yes","targets":["method_result:configure_safety#/methods/configure_safety/returns/properties/settings"]},
"group#8b9fc3ff4df9f7ad105a9d215cf970be20c9597487fb72d20ed250f1dd356894":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8b9fc3ff4df9f7ad105a9d215cf970be20c9597487fb72d20ed250f1dd356894","unstructured":"unresolved","targets":["method_result:configure_safety#/methods/configure_safety/returns/properties/settings/items"]},
"group#f107078fa45845ca3e9ed7c2580e3fb78f2a16862905ec2d99ce83acbcf0e789":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f107078fa45845ca3e9ed7c2580e3fb78f2a16862905ec2d99ce83acbcf0e789","unstructured":"yes","targets":["method_input:get_auth_status#/methods/get_auth_status/args"]},
"group#11caefa303f81af5d35b5d9770473fa82880f6d67ac1cf15f18a5ad7e8b078f2":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"11caefa303f81af5d35b5d9770473fa82880f6d67ac1cf15f18a5ad7e8b078f2","unstructured":"yes","targets":["method_result:get_auth_status#/methods/get_auth_status/returns"]},
"group#785072e3989b7fd3f5f71458ac65a99e5af7d130e4db4b069ac12cffb960c195":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"785072e3989b7fd3f5f71458ac65a99e5af7d130e4db4b069ac12cffb960c195","unstructured":"unresolved","targets":["method_result:get_auth_status#/methods/get_auth_status/returns/$defs/AntigravityAuthStatus"]},
"group#1e6c29422689349cf1ee0402bb37a6e6a5e5aa20c711fa36cd13ede9b37e8d26":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"1e6c29422689349cf1ee0402bb37a6e6a5e5aa20c711fa36cd13ede9b37e8d26","unstructured":"yes","targets":["method_result:get_auth_status#/methods/get_auth_status/returns/$defs/AntigravityAuthStatus/properties/scopes/items"]},
"group#d4b54a5556d5c921d78b50ae02447b9ccb47636f892fd7b4c680029250fb1a9d":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d4b54a5556d5c921d78b50ae02447b9ccb47636f892fd7b4c680029250fb1a9d","unstructured":"unresolved","targets":["method_result:get_auth_status#/methods/get_auth_status/returns/properties/auth"]},
"group#b3cd487e8ca59c161aa5a371bfa9be196e35c14c11fd23b3482bedee0b4e15ca":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b3cd487e8ca59c161aa5a371bfa9be196e35c14c11fd23b3482bedee0b4e15ca","unstructured":"yes","targets":["method_input:get_usage_report#/methods/get_usage_report/args"]},
"group#ec3b1846a5e4d7c3391c611c63097d1858c262e50ed2eaed3645414a5d3789a6":{"direct_pii":"unresolved","domain":"observability","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ec3b1846a5e4d7c3391c611c63097d1858c262e50ed2eaed3645414a5d3789a6","unstructured":"yes","targets":["method_result:get_usage_report#/methods/get_usage_report/returns"]},
"group#8a9d8cd95ca76068f66d1958c2dd2f825f26542b223802401dec4674a9d2fd28":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8a9d8cd95ca76068f66d1958c2dd2f825f26542b223802401dec4674a9d2fd28","unstructured":"unresolved","targets":["method_result:get_usage_report#/methods/get_usage_report/returns/$defs/LocalUsageReport"]},
"group#1da5c1391d329a51072d8481fdc0f8ed607f801285dc9578e16be87e3f309671":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1da5c1391d329a51072d8481fdc0f8ed607f801285dc9578e16be87e3f309671","unstructured":"yes","targets":["method_result:get_usage_report#/methods/get_usage_report/returns/$defs/LocalUsageReport/properties/models/additionalProperties"]},
"group#0b8e0f3677645391a306515129b018cbc29373533ac62d98629f9b050714e687":{"direct_pii":"unresolved","domain":"observability","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0b8e0f3677645391a306515129b018cbc29373533ac62d98629f9b050714e687","unstructured":"unresolved","targets":["method_result:get_usage_report#/methods/get_usage_report/returns/properties/usage"]}
}"####,
    }
}
// End source-owned Jev field context.
