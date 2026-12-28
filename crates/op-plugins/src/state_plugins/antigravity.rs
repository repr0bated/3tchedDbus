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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"application_component","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"27eee6cdd1e9818fb16dd692bd4870f616283d4ee26bec183bfed55e20662c07","st":[19,590,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Harm category.
    #[serde(default)]
    #[schemars(
        regex(pattern = "^HARM_CATEGORY_(UNSPECIFIED|HARASSMENT|HATE_SPEECH|SEXUALLY_EXPLICIT|DANGEROUS_CONTENT|CIVIC_INTEGRITY)$"),
        extend("x-oscal-subid" = "obs.software.antigravity.safety-setting.category@v1")
    )]
    pub category: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"application_component","ip":[10,1000],"pii":[0,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"67dc3208c0d45c3e941c13f83e72b759706d956e417e71ffe5fb6a2ad518ee44","st":[66,450,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Default blocking threshold.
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
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_281d6a31c6061ee16378e499_structured-v3_11","chunk_sha256":"0fe817002a71792a71497db472354878af0bda45a9e9cd07e95c685c9ca163ac","source_sha256":"800ac0212d43c1b228e55e931ca31c2c25ee7ec7b9d1702a2973a64553458acf","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/internal_spec_documents/caching_spec.md","version_id":"ver_281d6a31c6061ee16378e499"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":990,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"credential","source_fingerprint":"bfa25a45ec436b6aad0792d8d77019e363cc055f2f336cf698bb247588f440c6","st":[19,990,3],"unstructured":"unresolved","semantic_type_hint":"enum_discriminator"} */ /// Native credential kind (`authorized_user`, `service_account`, `api_key`, or `none`).
    pub credential_type: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"identity_access","decisions":{"direct_pii":[950,2150],"linkable_pii":[950,2150],"secret":[960,2680]},"ip":[0,1000],"pii":[20,980]},"rubric":"field-context-v5-semantic-choice","secret":"no","semantic_role":"unresolved","source_fingerprint":"0c1e8695c7d5e3bb5c0a2109779f2539c58e470d6c176468a4fc4d0156302e7b","st":[19,920,3],"unstructured":"unresolved","semantic_type_hint":"enum_discriminator"} */ /// Non-secret source class (`application_default_credentials` or `environment`).
    pub credential_source: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"identity_access","decisions":{"direct_pii":[910,2260],"linkable_pii":[910,2260],"secret":[970,2170]},"ip":[0,1000],"pii":[20,990]},"rubric":"field-context-v5-semantic-choice","secret":"no","semantic_role":"unresolved","source_fingerprint":"12b3746da9d4977f105d5f6776b81db8ab529f6c6f913bfff6b7d743d0b4b2c9","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// Whether enough credential material exists to attempt a provider request.
    pub credential_available: bool,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_5220","chunk_sha256":"2aa7f4cd332c9b6c3710284298fe2a4819b4de25de6bfd0c1d250eddc3543e63","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"credential","source_fingerprint":"9696bd59fd44d564ce95409d9acc87f671984c6b2182a2aa4657a776a8560a4f","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// Whether the credential owner can refresh this credential without a subprocess.
    pub refreshable: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"identity_access","ip":[0,1000],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2729795c4d316361d97c36f15f4be3b6081bf6a105fd90b0e943ad7e278db7d1","st":[3,740,3],"unstructured":"yes","semantic_type_hint":"collection"} */ /// OAuth scopes requested from the native credential owner.
    #[serde(default)]
    pub scopes: Vec<String>,
}

/// Locally observed usage for one provider model.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-opdbus-exact-json-schema" = true))]
pub struct LocalModelUsage {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"application_component","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"c2d059024ae1f8bd2e827fcc0adf0622bc77ec0d785b17723c1cd5a852780d6a","st":[8,900,3],"unstructured":"no","semantic_type_hint":"count"} */ pub requests: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"application_component","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"b8e25cd9ee7377c3f42e9254de091c39ba0ee1682dd8b5049e13180550d8881c","st":[8,690,3],"unstructured":"no","semantic_type_hint":"count"} */ pub prompt_tokens: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"application_component","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"4f75f7cbbd60abb42f8aa309fb620d5e5c8b341b57eea667b37617963931f144","st":[8,660,3],"unstructured":"no","semantic_type_hint":"count"} */ pub completion_tokens: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"application_component","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"3318c8f395360e7bf6403f8a047a8cff422c78a8744d9c87fe095efc562daf8d","st":[8,770,3],"unstructured":"no","semantic_type_hint":"count"} */ pub total_tokens: u64,
}

/// Durable usage report derived only from successful provider responses.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-opdbus-exact-json-schema" = true))]
pub struct LocalUsageReport {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"application_component","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"66ac97876c3df64d47617c126afaf25ff88839af3b6f108649dde46ad6fa3492","st":[66,460,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub source: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"application_component","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"5cb5082ff0e1f43543662a818bfe2d1e3ef6834f514b4233dbb143f7b7947bb4","st":[8,780,3],"unstructured":"no","semantic_type_hint":"count"} */ pub requests: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":230,"context":"structural_metadata","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"54348f0bfb263ca84108edae47513b76111b8243b9e09c1ca7aff250d5fb7ce3","st":[8,670,3],"unstructured":"no","semantic_type_hint":"count"} */ pub prompt_tokens: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":270,"context":"code_schema","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"f9a856ce8b1be6760c2d6994076d90ad4965656409013543ec8cb627b0d94c3a","st":[8,690,3],"unstructured":"no","semantic_type_hint":"count"} */ pub completion_tokens: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"application_component","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"a4041769aaee2f8af47d02b3aac7d43bba7ad6c51092c6a835892eeb77b13724","st":[8,670,3],"unstructured":"no","semantic_type_hint":"count"} */ pub total_tokens: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"application_component","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a42f0f654e6364dc47581789921094b585fbc07cbe36f61aba8ca33ddec5701d","st":[35,660,3],"unstructured":"yes","semantic_type_hint":"map"} */ #[serde(default)]
    pub models: HashMap<String, LocalModelUsage>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"structural_metadata","ip":[0,1000],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"8e7b73fff8e9a29e38de31748948d8cc4b704177e740087c0e57c2a8a081b95d","st":[68,950,3],"unstructured":"yes","semantic_type_hint":"timestamp"} */ #[serde(default)]
    pub last_recorded_at: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct GetUsageReportInput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"workflow_operation","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3e68429b140d9cce558c9d0d907c39a1c9c19ad5b4f40e7955731c2d1013091e","st":[57,840,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Restrict the local response ledger to one exact model id.
    #[serde(default)]
    #[schemars(length(min = 1, max = 256), regex(pattern = "^[A-Za-z0-9._-]+$"))]
    pub model: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-opdbus-exact-json-schema" = true))]
pub struct ConfigureSafetyInput {
    /// Revision of the shared Antigravity runtime document; zero means absent.
    pub expected_revision: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"application_component","ip":[20,980],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"79c3c98171f369ad4ab2b9ffb662309857c0baa4e3d5703964e6d01851720bc6","st":[3,990,3],"unstructured":"yes","semantic_type_hint":"collection"} */ /// Complete Gemini `safetySettings` replacement applied to later requests.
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
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6f6347b5b7e228b7b10c588_structured-v3_13","chunk_sha256":"273d9c7a168f4ad35510ef614ecd4b748fd402ccb02176e9d4bc45bfac35609d","source_sha256":"206d505d3da9aa63f2445de4b0e2df017d82efe97ff9afdbf4e55c880b472553","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/src/content/rev4/resources/xml/FedRAMP_extensions.xml","version_id":"ver_f6f6347b5b7e228b7b10c588"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":880,"context":"application_component"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"observed_state","source_fingerprint":"75579e0f3bf343c01965b8d93b6c59b5b6b12c1302ca6d54d616343cb75af653","st":[64,960,1],"unstructured":"yes","semantic_type_hint":"status"} */ /// Operational status.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.antigravity.status@v1"))]
    pub status: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_35f5eb891275eba8d69849ee_structured-v2_2390","chunk_sha256":"d1cb197101cccfa050d33e50ed6587ca4038a1d6fbdb0ca40f8bae4c6cf90de8","source_sha256":"9ada1f640b91072b96ffed1fd469cbef62fab4a4b53817088c603c2a7111f6ff","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_35f5eb891275eba8d69849ee"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":980,"context":"identity_access","pii":[450,540]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"credential","source_fingerprint":"493753d27dbfa689039d78b9d268d2b1d45dc24c95f31ba82f2f72e6d6411305","st":[65,970,3],"unstructured":"yes","semantic_type_hint":"structured_record"} */ /// Sanitized native credential observation.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"application_component","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"48240b4199545fd15d9817623fb76ff211cbc99bb97567d373e624a8b5a8f612","st":[19,880,3],"unstructured":"yes","semantic_type_hint":"enum_discriminator"} */ /// Provider protocol selected in the shared runtime document.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.antigravity.provider@v1"))]
    pub provider: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"application_component","ip":[20,980],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"0f955d9ee6f556e3816b6acb335d8a74e77ae6f1604b8ffb687673250132a38d","st":[71,990,3],"unstructured":"yes","semantic_type_hint":"uri"} */ /// Provider base URL selected in the shared runtime document.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.antigravity.base-url@v1"))]
    pub base_url: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"application_component","ip":[30,980],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"d4d1a9eab70b686778c5a85d68dd6b6e870c69571d6a816989afdbc92a7a99a3","st":[3,980,3],"unstructured":"yes","semantic_type_hint":"collection"} */ /// Safety filter settings.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.service.antigravity.safety-settings@v1"))]
    pub safety_settings: Vec<SafetySetting>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"application_component","ip":[10,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d079e8e7a7ea9d89baafdf70f31225c958002a57c5e374366f9e17a2584bad2c","st":[65,970,3],"unstructured":"yes","semantic_type_hint":"structured_record"} */ /// Local response usage. This contains no provider quota or billing claim.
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
"group#27eee6cdd1e9818fb16dd692bd4870f616283d4ee26bec183bfed55e20662c07":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"application_component","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"27eee6cdd1e9818fb16dd692bd4870f616283d4ee26bec183bfed55e20662c07","st":[19,590,3],"unstructured":"yes","targets":["method_input:configure_safety#/methods/configure_safety/args/$defs/SafetySetting/properties/category","method_result:configure_safety#/methods/configure_safety/returns/$defs/SafetySetting/properties/category","state#/fields/safety_settings/field_type/array/object/category"]},
"group#67dc3208c0d45c3e941c13f83e72b759706d956e417e71ffe5fb6a2ad518ee44":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"application_component","ip":[10,1000],"pii":[0,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"67dc3208c0d45c3e941c13f83e72b759706d956e417e71ffe5fb6a2ad518ee44","st":[66,450,3],"unstructured":"yes","targets":["method_input:configure_safety#/methods/configure_safety/args/$defs/SafetySetting/properties/threshold","method_result:configure_safety#/methods/configure_safety/returns/$defs/SafetySetting/properties/threshold","state#/fields/safety_settings/field_type/array/object/threshold"]},
"group#bfa25a45ec436b6aad0792d8d77019e363cc055f2f336cf698bb247588f440c6":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_281d6a31c6061ee16378e499_structured-v3_11","chunk_sha256":"0fe817002a71792a71497db472354878af0bda45a9e9cd07e95c685c9ca163ac","source_sha256":"800ac0212d43c1b228e55e931ca31c2c25ee7ec7b9d1702a2973a64553458acf","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/internal_spec_documents/caching_spec.md","version_id":"ver_281d6a31c6061ee16378e499"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":990,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"credential","source_fingerprint":"bfa25a45ec436b6aad0792d8d77019e363cc055f2f336cf698bb247588f440c6","st":[19,990,3],"unstructured":"unresolved","targets":["method_result:get_auth_status#/methods/get_auth_status/returns/$defs/AntigravityAuthStatus/properties/credential_type","state#/fields/auth/field_type/json_schema/properties/credential_type"]},
"group#0c1e8695c7d5e3bb5c0a2109779f2539c58e470d6c176468a4fc4d0156302e7b":{"direct_pii":"no","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"identity_access","decisions":{"direct_pii":[950,2150],"linkable_pii":[950,2150],"secret":[960,2680]},"ip":[0,1000],"pii":[20,980]},"rubric":"field-context-v5-semantic-choice","secret":"no","semantic_role":"unresolved","source_fingerprint":"0c1e8695c7d5e3bb5c0a2109779f2539c58e470d6c176468a4fc4d0156302e7b","st":[19,920,3],"unstructured":"unresolved","targets":["method_result:get_auth_status#/methods/get_auth_status/returns/$defs/AntigravityAuthStatus/properties/credential_source","state#/fields/auth/field_type/json_schema/properties/credential_source"]},
"group#12b3746da9d4977f105d5f6776b81db8ab529f6c6f913bfff6b7d743d0b4b2c9":{"direct_pii":"no","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"identity_access","decisions":{"direct_pii":[910,2260],"linkable_pii":[910,2260],"secret":[970,2170]},"ip":[0,1000],"pii":[20,990]},"rubric":"field-context-v5-semantic-choice","secret":"no","semantic_role":"unresolved","source_fingerprint":"12b3746da9d4977f105d5f6776b81db8ab529f6c6f913bfff6b7d743d0b4b2c9","st":[1,1000,3],"unstructured":"no","targets":["method_result:get_auth_status#/methods/get_auth_status/returns/$defs/AntigravityAuthStatus/properties/credential_available","state#/fields/auth/field_type/json_schema/properties/credential_available"]},
"group#9696bd59fd44d564ce95409d9acc87f671984c6b2182a2aa4657a776a8560a4f":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_5220","chunk_sha256":"2aa7f4cd332c9b6c3710284298fe2a4819b4de25de6bfd0c1d250eddc3543e63","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"credential","source_fingerprint":"9696bd59fd44d564ce95409d9acc87f671984c6b2182a2aa4657a776a8560a4f","st":[1,1000,3],"unstructured":"no","targets":["method_result:get_auth_status#/methods/get_auth_status/returns/$defs/AntigravityAuthStatus/properties/refreshable","state#/fields/auth/field_type/json_schema/properties/refreshable"]},
"group#2729795c4d316361d97c36f15f4be3b6081bf6a105fd90b0e943ad7e278db7d1":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"identity_access","ip":[0,1000],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2729795c4d316361d97c36f15f4be3b6081bf6a105fd90b0e943ad7e278db7d1","st":[3,740,3],"unstructured":"yes","targets":["method_result:get_auth_status#/methods/get_auth_status/returns/$defs/AntigravityAuthStatus/properties/scopes","state#/fields/auth/field_type/json_schema/properties/scopes"]},
"group#c2d059024ae1f8bd2e827fcc0adf0622bc77ec0d785b17723c1cd5a852780d6a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"application_component","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"c2d059024ae1f8bd2e827fcc0adf0622bc77ec0d785b17723c1cd5a852780d6a","st":[8,900,3],"unstructured":"no","targets":["method_result:get_usage_report#/methods/get_usage_report/returns/$defs/LocalModelUsage/properties/requests","state#/fields/usage/field_type/json_schema/$defs/LocalModelUsage/properties/requests"]},
"group#b8e25cd9ee7377c3f42e9254de091c39ba0ee1682dd8b5049e13180550d8881c":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"application_component","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"b8e25cd9ee7377c3f42e9254de091c39ba0ee1682dd8b5049e13180550d8881c","st":[8,690,3],"unstructured":"no","targets":["method_result:get_usage_report#/methods/get_usage_report/returns/$defs/LocalModelUsage/properties/prompt_tokens","state#/fields/usage/field_type/json_schema/$defs/LocalModelUsage/properties/prompt_tokens"]},
"group#4f75f7cbbd60abb42f8aa309fb620d5e5c8b341b57eea667b37617963931f144":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"application_component","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"4f75f7cbbd60abb42f8aa309fb620d5e5c8b341b57eea667b37617963931f144","st":[8,660,3],"unstructured":"no","targets":["method_result:get_usage_report#/methods/get_usage_report/returns/$defs/LocalModelUsage/properties/completion_tokens","state#/fields/usage/field_type/json_schema/$defs/LocalModelUsage/properties/completion_tokens"]},
"group#3318c8f395360e7bf6403f8a047a8cff422c78a8744d9c87fe095efc562daf8d":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"application_component","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"3318c8f395360e7bf6403f8a047a8cff422c78a8744d9c87fe095efc562daf8d","st":[8,770,3],"unstructured":"no","targets":["method_result:get_usage_report#/methods/get_usage_report/returns/$defs/LocalModelUsage/properties/total_tokens","state#/fields/usage/field_type/json_schema/$defs/LocalModelUsage/properties/total_tokens"]},
"group#66ac97876c3df64d47617c126afaf25ff88839af3b6f108649dde46ad6fa3492":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"application_component","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"66ac97876c3df64d47617c126afaf25ff88839af3b6f108649dde46ad6fa3492","st":[66,460,3],"unstructured":"yes","targets":["method_result:get_usage_report#/methods/get_usage_report/returns/$defs/LocalUsageReport/properties/source"]},
"group#5cb5082ff0e1f43543662a818bfe2d1e3ef6834f514b4233dbb143f7b7947bb4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"application_component","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"5cb5082ff0e1f43543662a818bfe2d1e3ef6834f514b4233dbb143f7b7947bb4","st":[8,780,3],"unstructured":"no","targets":["method_result:get_usage_report#/methods/get_usage_report/returns/$defs/LocalUsageReport/properties/requests"]},
"group#54348f0bfb263ca84108edae47513b76111b8243b9e09c1ca7aff250d5fb7ce3":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":230,"context":"structural_metadata","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"54348f0bfb263ca84108edae47513b76111b8243b9e09c1ca7aff250d5fb7ce3","st":[8,670,3],"unstructured":"no","targets":["method_result:get_usage_report#/methods/get_usage_report/returns/$defs/LocalUsageReport/properties/prompt_tokens"]},
"group#f9a856ce8b1be6760c2d6994076d90ad4965656409013543ec8cb627b0d94c3a":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":270,"context":"code_schema","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"f9a856ce8b1be6760c2d6994076d90ad4965656409013543ec8cb627b0d94c3a","st":[8,690,3],"unstructured":"no","targets":["method_result:get_usage_report#/methods/get_usage_report/returns/$defs/LocalUsageReport/properties/completion_tokens"]},
"group#a4041769aaee2f8af47d02b3aac7d43bba7ad6c51092c6a835892eeb77b13724":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"application_component","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"a4041769aaee2f8af47d02b3aac7d43bba7ad6c51092c6a835892eeb77b13724","st":[8,670,3],"unstructured":"no","targets":["method_result:get_usage_report#/methods/get_usage_report/returns/$defs/LocalUsageReport/properties/total_tokens"]},
"group#a42f0f654e6364dc47581789921094b585fbc07cbe36f61aba8ca33ddec5701d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"application_component","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a42f0f654e6364dc47581789921094b585fbc07cbe36f61aba8ca33ddec5701d","st":[35,660,3],"unstructured":"yes","targets":["method_result:get_usage_report#/methods/get_usage_report/returns/$defs/LocalUsageReport/properties/models"]},
"group#8e7b73fff8e9a29e38de31748948d8cc4b704177e740087c0e57c2a8a081b95d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"structural_metadata","ip":[0,1000],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"8e7b73fff8e9a29e38de31748948d8cc4b704177e740087c0e57c2a8a081b95d","st":[68,950,3],"unstructured":"yes","targets":["method_result:get_usage_report#/methods/get_usage_report/returns/$defs/LocalUsageReport/properties/last_recorded_at"]},
"group#3e68429b140d9cce558c9d0d907c39a1c9c19ad5b4f40e7955731c2d1013091e":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"workflow_operation","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3e68429b140d9cce558c9d0d907c39a1c9c19ad5b4f40e7955731c2d1013091e","st":[57,840,3],"unstructured":"yes","targets":["method_input:get_usage_report#/methods/get_usage_report/args/properties/model"]},
"group#79c3c98171f369ad4ab2b9ffb662309857c0baa4e3d5703964e6d01851720bc6":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"application_component","ip":[20,980],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"79c3c98171f369ad4ab2b9ffb662309857c0baa4e3d5703964e6d01851720bc6","st":[3,990,3],"unstructured":"yes","targets":["method_input:configure_safety#/methods/configure_safety/args/properties/settings"]},
"group#75579e0f3bf343c01965b8d93b6c59b5b6b12c1302ca6d54d616343cb75af653":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6f6347b5b7e228b7b10c588_structured-v3_13","chunk_sha256":"273d9c7a168f4ad35510ef614ecd4b748fd402ccb02176e9d4bc45bfac35609d","source_sha256":"206d505d3da9aa63f2445de4b0e2df017d82efe97ff9afdbf4e55c880b472553","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/src/content/rev4/resources/xml/FedRAMP_extensions.xml","version_id":"ver_f6f6347b5b7e228b7b10c588"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":880,"context":"application_component"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"observed_state","source_fingerprint":"75579e0f3bf343c01965b8d93b6c59b5b6b12c1302ca6d54d616343cb75af653","st":[64,960,1],"unstructured":"yes","targets":["state#/fields/status"]},
"group#493753d27dbfa689039d78b9d268d2b1d45dc24c95f31ba82f2f72e6d6411305":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_35f5eb891275eba8d69849ee_structured-v2_2390","chunk_sha256":"d1cb197101cccfa050d33e50ed6587ca4038a1d6fbdb0ca40f8bae4c6cf90de8","source_sha256":"9ada1f640b91072b96ffed1fd469cbef62fab4a4b53817088c603c2a7111f6ff","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_35f5eb891275eba8d69849ee"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":980,"context":"identity_access","pii":[450,540]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"credential","source_fingerprint":"493753d27dbfa689039d78b9d268d2b1d45dc24c95f31ba82f2f72e6d6411305","st":[65,970,3],"unstructured":"yes","targets":["state#/fields/auth"]},
"group#48240b4199545fd15d9817623fb76ff211cbc99bb97567d373e624a8b5a8f612":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"application_component","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"48240b4199545fd15d9817623fb76ff211cbc99bb97567d373e624a8b5a8f612","st":[19,880,3],"unstructured":"yes","targets":["state#/fields/provider"]},
"group#0f955d9ee6f556e3816b6acb335d8a74e77ae6f1604b8ffb687673250132a38d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"application_component","ip":[20,980],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"0f955d9ee6f556e3816b6acb335d8a74e77ae6f1604b8ffb687673250132a38d","st":[71,990,3],"unstructured":"yes","targets":["state#/fields/base_url"]},
"group#d4d1a9eab70b686778c5a85d68dd6b6e870c69571d6a816989afdbc92a7a99a3":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"application_component","ip":[30,980],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"d4d1a9eab70b686778c5a85d68dd6b6e870c69571d6a816989afdbc92a7a99a3","st":[3,980,3],"unstructured":"yes","targets":["state#/fields/safety_settings"]},
"group#d079e8e7a7ea9d89baafdf70f31225c958002a57c5e374366f9e17a2584bad2c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"application_component","ip":[10,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d079e8e7a7ea9d89baafdf70f31225c958002a57c5e374366f9e17a2584bad2c","st":[65,970,3],"unstructured":"yes","targets":["state#/fields/usage"]},
"group#017ebba1a355a9f9dc074cf088a1f7ff4bfa93556f2f7e3f85fad8c62ad93d81":{"direct_pii":"no","domain":"audit","evidence":[{"chunk_id":"chk_ver_35f5eb891275eba8d69849ee_structured-v2_2390","chunk_sha256":"d1cb197101cccfa050d33e50ed6587ca4038a1d6fbdb0ca40f8bae4c6cf90de8","source_sha256":"9ada1f640b91072b96ffed1fd469cbef62fab4a4b53817088c603c2a7111f6ff","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_35f5eb891275eba8d69849ee"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"017ebba1a355a9f9dc074cf088a1f7ff4bfa93556f2f7e3f85fad8c62ad93d81","st":[72,830,3],"unstructured":"yes","targets":["state#/fields/actor_id"]},
"group#0ef727ae9d715d18c66f21b46961f52a5fa61aec4214d9fe79f7226799f9ffec":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"identity_access","ip":[10,990],"pii":[310,680]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0ef727ae9d715d18c66f21b46961f52a5fa61aec4214d9fe79f7226799f9ffec","st":[65,780,3],"unstructured":"yes","targets":["state#/fields/auth/field_type/json_schema"]},
"group#3a1407f6f1c9ab84736b7d9ec1a1b03bf00f2c57aee8d7611cc0fbac5f4935f2":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"identity_access","ip":[10,1000],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3a1407f6f1c9ab84736b7d9ec1a1b03bf00f2c57aee8d7611cc0fbac5f4935f2","st":[47,790,3],"unstructured":"yes","targets":["state#/fields/auth/field_type/json_schema/properties/scopes/items"]},
"group#73e8f281f120444346d169f3189a75884d7b6122005ea94a6ebda42c29535b9b":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"identity_access","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"73e8f281f120444346d169f3189a75884d7b6122005ea94a6ebda42c29535b9b","st":[47,570,3],"unstructured":"yes","targets":["state#/fields/capability_id"]},
"group#4f7ddb3e8ebcae5b258c80b0552f9ee4bb5717806c3dc339606dc25034911a88":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"application_component","ip":[30,980],"pii":[10,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"4f7ddb3e8ebcae5b258c80b0552f9ee4bb5717806c3dc339606dc25034911a88","st":[57,810,3],"unstructured":"yes","targets":["state#/fields/llm_plugin"]},
"group#01dd786b304cda5e771579dbc81541cd15e27c67f1a9856bf94f0e069d088e5e":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"application_component","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"01dd786b304cda5e771579dbc81541cd15e27c67f1a9856bf94f0e069d088e5e","st":[57,500,3],"unstructured":"yes","targets":["state#/fields/provider_route"]},
"group#93c88da01469d0d6b0b77e08467f29a77904d31dc8487fb68ab45c3049171095":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"application_component","ip":[20,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"93c88da01469d0d6b0b77e08467f29a77904d31dc8487fb68ab45c3049171095","st":[3,990,3],"unstructured":"yes","targets":["state#/fields/safety_settings/field_type/array"]},
"group#04578283f5cabdac32549c53912ef2fd4aa64cc34106b0d1906abe4fe8890c21":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"application_component","ip":[10,990],"pii":[10,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"04578283f5cabdac32549c53912ef2fd4aa64cc34106b0d1906abe4fe8890c21","st":[57,910,3],"unstructured":"yes","targets":["state#/fields/selected_model"]},
"group#c2e46eb616a36f4656cb581a32bd31368ab242fb80630890955c75d0bccfa194":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"code_schema","ip":[40,980],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c2e46eb616a36f4656cb581a32bd31368ab242fb80630890955c75d0bccfa194","st":[65,930,3],"unstructured":"unresolved","targets":["state#/fields/usage/field_type/json_schema"]},
"group#6639d0b89b236604f6dcefd6eb74b3eeff6ac74a65b55d49f1c47b20e0d0ba33":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"code_schema","ip":[20,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6639d0b89b236604f6dcefd6eb74b3eeff6ac74a65b55d49f1c47b20e0d0ba33","st":[65,960,3],"unstructured":"unresolved","targets":["method_result:get_usage_report#/methods/get_usage_report/returns/$defs/LocalModelUsage","state#/fields/usage/field_type/json_schema/$defs/LocalModelUsage"]},
"group#f6d921d77a7561cd44d90fbdc2069bfcee2cb4915378c588244437e315142493":{"direct_pii":"no","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":270,"context":"code_schema","decisions":{"direct_pii":[980,2100],"linkable_pii":[980,2100],"secret":[850,2150]},"ip":[0,1000],"pii":[10,990]},"rubric":"field-context-v5-semantic-choice","secret":"no","semantic_role":"measurement","source_fingerprint":"f6d921d77a7561cd44d90fbdc2069bfcee2cb4915378c588244437e315142493","st":[8,690,3],"unstructured":"no","targets":["state#/fields/usage/field_type/json_schema/properties/completion_tokens"]},
"group#25b6d99c5cb287a492c8f33eb775d0434db565b7544ac3df0631d0a67cfb3762":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_648dd804ba66bded1ca50c03_structured-v3_19","chunk_sha256":"73581eb23297a61bca0235e52fd6289a64e746bec0b4e822ac99b4aa7faf516d","source_sha256":"ed28b68c8e56cc7d39f0c6076a5d7da3e8100fbe25abf5bb731120bd34f8817e","source_uri":"https://github.com/usnistgov/OSCAL/releases/download/v1.2.3/oscal_mapping_schema.json","version_id":"ver_648dd804ba66bded1ca50c03"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":300,"context":"code_schema"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"25b6d99c5cb287a492c8f33eb775d0434db565b7544ac3df0631d0a67cfb3762","st":[68,870,3],"unstructured":"unresolved","targets":["state#/fields/usage/field_type/json_schema/properties/last_recorded_at"]},
"group#02590c1eaea438e5f98ac0453d61c8f7d0ce68120cfbaae6c778d97ad7467f83":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"code_schema","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"02590c1eaea438e5f98ac0453d61c8f7d0ce68120cfbaae6c778d97ad7467f83","st":[35,490,3],"unstructured":"yes","targets":["state#/fields/usage/field_type/json_schema/properties/models"]},
"group#0bc49cbee641279b734d3435d8a4de45519cf5b8ee516fd16058ad0ed283082f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"code_schema","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0bc49cbee641279b734d3435d8a4de45519cf5b8ee516fd16058ad0ed283082f","st":[59,1000,2],"unstructured":"yes","targets":["state#/fields/usage/field_type/json_schema/properties/models/additionalProperties"]},
"group#5704559b33797d64628be1a58bd684ea0ad718917b1f417d415268bc10255fa0":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"application_component","decisions":{"secret":[800,2010]},"ip":[0,1000],"pii":[10,990]},"rubric":"field-context-v5-semantic-choice","secret":"no","semantic_role":"measurement","source_fingerprint":"5704559b33797d64628be1a58bd684ea0ad718917b1f417d415268bc10255fa0","st":[8,550,3],"unstructured":"no","targets":["state#/fields/usage/field_type/json_schema/properties/prompt_tokens"]},
"group#353561e2faadd042b2efb6cb2995acea9afac4b02d2e6c06802c319f33e539d4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"application_component","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"353561e2faadd042b2efb6cb2995acea9afac4b02d2e6c06802c319f33e539d4","st":[8,880,3],"unstructured":"no","targets":["state#/fields/usage/field_type/json_schema/properties/requests"]},
"group#4616013df686c36737344c5c16e081df6b18e721e15b82d730517605599f7b42":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"structural_metadata","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4616013df686c36737344c5c16e081df6b18e721e15b82d730517605599f7b42","st":[66,700,3],"unstructured":"yes","targets":["state#/fields/usage/field_type/json_schema/properties/source"]},
"group#b2e43024753f4d257527cc463e7e1e503b4b4b576f432058c3c1d96ac9cb4e8b":{"direct_pii":"no","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"structural_metadata","decisions":{"direct_pii":[960,2080],"linkable_pii":[960,2080]},"ip":[0,1000],"pii":[10,990]},"rubric":"field-context-v5-semantic-choice","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"b2e43024753f4d257527cc463e7e1e503b4b4b576f432058c3c1d96ac9cb4e8b","st":[36,480,3],"unstructured":"no","targets":["state#/fields/usage/field_type/json_schema/properties/total_tokens"]},
"group#04f52af82efef54ae872de60e42e84efd88d6a83fa27c74afc894f6d26778aa3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"workflow_operation","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"04f52af82efef54ae872de60e42e84efd88d6a83fa27c74afc894f6d26778aa3","st":[65,1000,2],"unstructured":"yes","targets":["method_input:configure_safety#/methods/configure_safety/args"]},
"group#6d2859f12d459122120d7035fdf8578979864735063b0afa2a006be39769e6d7":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"code_schema","ip":[20,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"6d2859f12d459122120d7035fdf8578979864735063b0afa2a006be39769e6d7","st":[65,980,3],"unstructured":"yes","targets":["method_input:configure_safety#/methods/configure_safety/args/$defs/SafetySetting","method_result:configure_safety#/methods/configure_safety/returns/$defs/SafetySetting"]},
"group#b3b0b8f51333407b40d468ce870275ff5413b1499138d736d3d2f31f166b29f3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"structural_metadata","ip":[0,1000],"pii":[0,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b3b0b8f51333407b40d468ce870275ff5413b1499138d736d3d2f31f166b29f3","st":[76,980,3],"unstructured":"no","targets":["method_input:configure_safety#/methods/configure_safety/args/properties/expected_revision"]},
"group#e642f67da8a419a8d4c0a1e8fea652dded755ab28e494c8e10841da18bfa8816":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":240,"context":"code_schema","ip":[20,980],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e642f67da8a419a8d4c0a1e8fea652dded755ab28e494c8e10841da18bfa8816","st":[59,1000,2],"unstructured":"unresolved","targets":["method_input:configure_safety#/methods/configure_safety/args/properties/settings/items"]},
"group#cf46b8bbb9680c5d1273c9abc98fd75afe3c088f0c4f9ff1477190c78eb643d9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"code_schema","ip":[20,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"cf46b8bbb9680c5d1273c9abc98fd75afe3c088f0c4f9ff1477190c78eb643d9","st":[65,1000,2],"unstructured":"yes","targets":["method_result:configure_safety#/methods/configure_safety/returns"]},
"group#f54b252aede6ce3f8ff3bcc5f2ceb176048ef73b786e7d7dec5285d2d10fc190":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"structural_metadata","ip":[0,1000],"pii":[10,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f54b252aede6ce3f8ff3bcc5f2ceb176048ef73b786e7d7dec5285d2d10fc190","st":[76,790,3],"unstructured":"no","targets":["method_result:configure_safety#/methods/configure_safety/returns/properties/revision"]},
"group#06fc55866d0275c35138da07fd3fc608d0b500413d258fd62efef62a59f7a92b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"compliance_audit","ip":[20,980],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"06fc55866d0275c35138da07fd3fc608d0b500413d258fd62efef62a59f7a92b","st":[3,970,3],"unstructured":"yes","targets":["method_result:configure_safety#/methods/configure_safety/returns/properties/settings"]},
"group#dbcea33d025939926ab6e2b1799a35127c73d0e7bf79097882b20108f8156631":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"structural_metadata","ip":[20,980],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dbcea33d025939926ab6e2b1799a35127c73d0e7bf79097882b20108f8156631","st":[59,1000,2],"unstructured":"unresolved","targets":["method_result:configure_safety#/methods/configure_safety/returns/properties/settings/items"]},
"group#7df5170e5839af8c45f4ce86eca744ee29f180d0e2fba036542fdcdf3efc0ad9":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":260,"context":"code_schema","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7df5170e5839af8c45f4ce86eca744ee29f180d0e2fba036542fdcdf3efc0ad9","st":[65,1000,2],"unstructured":"yes","targets":["method_input:get_auth_status#/methods/get_auth_status/args"]},
"group#fe7c57cab4bf64e29317677bd381d5e7673d33f96217323a3a0d46107a173770":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"identity_access","ip":[10,990],"pii":[210,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"fe7c57cab4bf64e29317677bd381d5e7673d33f96217323a3a0d46107a173770","st":[65,1000,2],"unstructured":"yes","targets":["method_result:get_auth_status#/methods/get_auth_status/returns"]},
"group#4f9a5f6ce3b4a792ce0a31908713ceae65133347dbc3ddf2b29ec5eb87e51c5c":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"identity_access","ip":[10,990],"pii":[210,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4f9a5f6ce3b4a792ce0a31908713ceae65133347dbc3ddf2b29ec5eb87e51c5c","st":[65,980,3],"unstructured":"unresolved","targets":["method_result:get_auth_status#/methods/get_auth_status/returns/$defs/AntigravityAuthStatus"]},
"group#d3857c621104a402c21e3e5762c2f89e1af8fec10be2dc4deae7a54196ac5996":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"identity_access","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"d3857c621104a402c21e3e5762c2f89e1af8fec10be2dc4deae7a54196ac5996","st":[47,900,3],"unstructured":"yes","targets":["method_result:get_auth_status#/methods/get_auth_status/returns/$defs/AntigravityAuthStatus/properties/scopes/items"]},
"group#1cb4fd08382c3bf79575fb6658f44b81e8a8ec402a88d7cc3dbc6b33b10d095d":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"identity_access","ip":[0,1000],"pii":[220,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1cb4fd08382c3bf79575fb6658f44b81e8a8ec402a88d7cc3dbc6b33b10d095d","st":[59,780,3],"unstructured":"unresolved","targets":["method_result:get_auth_status#/methods/get_auth_status/returns/properties/auth"]},
"group#69b41cc9f35d1ff026a923e43bddd107da1709f51d0b5a389ce9c63ec07923ad":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"code_schema","ip":[20,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"69b41cc9f35d1ff026a923e43bddd107da1709f51d0b5a389ce9c63ec07923ad","st":[65,1000,2],"unstructured":"yes","targets":["method_input:get_usage_report#/methods/get_usage_report/args"]},
"group#ef52c97009b4262949955349b4d910a55b81fa9e7820fc4180cde6b7f8cb54f0":{"direct_pii":"unresolved","domain":"observability","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"code_schema","ip":[20,980],"pii":[160,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ef52c97009b4262949955349b4d910a55b81fa9e7820fc4180cde6b7f8cb54f0","st":[65,1000,2],"unstructured":"yes","targets":["method_result:get_usage_report#/methods/get_usage_report/returns"]},
"group#54a27a612e852c85a03c1daa821fbecfbafde2909d2d1dc6bc56fdc033f7623a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"code_schema","ip":[20,980],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"54a27a612e852c85a03c1daa821fbecfbafde2909d2d1dc6bc56fdc033f7623a","st":[65,990,3],"unstructured":"unresolved","targets":["method_result:get_usage_report#/methods/get_usage_report/returns/$defs/LocalUsageReport"]},
"group#beb0b51d488ad9459c7d6af48afd923b522a625377ba5ceb807c4934967e6113":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"code_schema","ip":[30,970],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"beb0b51d488ad9459c7d6af48afd923b522a625377ba5ceb807c4934967e6113","st":[59,1000,2],"unstructured":"yes","targets":["method_result:get_usage_report#/methods/get_usage_report/returns/$defs/LocalUsageReport/properties/models/additionalProperties"]},
"group#e6ab8af0f82cf37c7922d51a7711ab33dcdb245fce17cd4d70be49fa210c1396":{"direct_pii":"unresolved","domain":"observability","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"code_schema","ip":[20,990],"pii":[140,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e6ab8af0f82cf37c7922d51a7711ab33dcdb245fce17cd4d70be49fa210c1396","st":[59,830,3],"unstructured":"unresolved","targets":["method_result:get_usage_report#/methods/get_usage_report/returns/properties/usage"]}
}"####,
    }
}
// End source-owned Jev field context.
