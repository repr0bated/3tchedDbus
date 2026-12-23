use anyhow::Result;
use async_trait::async_trait;
use op_state::{ApplyResult, Checkpoint, PluginCapabilities, StateDiff, StatePlugin};
use op_state_store::PluginSchema;
use serde::{Deserialize, Serialize};
use simd_json::OwnedValue as Value;

/// Provider options read from the durable runtime document.
#[derive(Debug, Clone, Serialize, Deserialize, Default, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.software.antigravity-chat.config.schema@v1"))]
pub struct ChatConfig {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f0af24e825f76bead1bc2fe3bbe64350a0df2fb4a39a3cab2ae00ed3fee4f8be","unstructured":"yes"} */ /// Provider protocol selected by the durable runtime owner.
    #[serde(default = "default_provider_route")]
    #[schemars(extend("x-oscal-subid" = "mut.software.antigravity-chat.config-provider@v1"))]
    pub provider: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a776788e82eab66f0544af9eeb5a552c2d5e318b570bd1d225b62e8751167464","unstructured":"yes"} */ /// Base URL consumed by native provider requests.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.antigravity-chat.config-base-url@v1"))]
    pub base_url: String,
}

/// Bounded native readback from an OpenAI-compatible `/v1/models` endpoint.
#[derive(Debug, Clone, Serialize, Deserialize, Default, schemars::JsonSchema)]
#[schemars(extend("x-opdbus-exact-json-schema" = true))]
pub struct NativeBridgeStatus {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"850b2db5b15d04488739200e3e00046da5f37219a981a827f81c8ad8402aa598","unstructured":"yes"} */ pub url: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"5aeef386382d1c3d68e95e3b5c0502c3255767edee546240afc675f0ff7615f7","unstructured":"no"} */ pub reachable: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"26c9697ffb3f27e072a08b2e892283dcaec0deeedf1847a3e87299ac726c8521","unstructured":"no"} */ pub http_status: u16,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"88ea9d80e22a8cdb4da90de295c73637482beb1b6fe50725e9ed2f5dd6e44230","unstructured":"yes"} */ #[serde(default)]
    pub model_ids: Vec<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"b5f3e37a45ffbffda03251825e2fe061cede4313959d0dc369d36074200d5da3","unstructured":"yes"} */ pub checked_at: String,
}

/// Sanitized receipt from the Google credential owner.
#[derive(Debug, Clone, Serialize, Deserialize, Default, schemars::JsonSchema)]
#[schemars(extend("x-opdbus-exact-json-schema" = true))]
pub struct TokenRefreshReceipt {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_35f5eb891275eba8d69849ee_structured-v2_2392","chunk_sha256":"1b021b65ed472d9a0083f7762aa48bd4d5fa1280cb0d2fc4264f54ba9681c1f5","source_sha256":"9ada1f640b91072b96ffed1fd469cbef62fab4a4b53817088c603c2a7111f6ff","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_35f5eb891275eba8d69849ee"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"credential","source_fingerprint":"83acd0e37aa3b1e9646f1c9cb1ccfb21e723d9a3f103d51ea35b72ad77d74a2c","unstructured":"yes"} */ pub credential_type: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_5220","chunk_sha256":"2aa7f4cd332c9b6c3710284298fe2a4819b4de25de6bfd0c1d250eddc3543e63","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"e07d6a2f56eee43269deacd1ed80044bc3152387f2b47a2e2ff89b95033fbba0","unstructured":"no"} */ /// A valid access token was obtained and discarded without disclosure.
    pub token_available: bool,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_e823fd303d024a79cf4c1bfb_structured-v3_347","chunk_sha256":"d39e4794cbddadd0f13b367fb17f10785285bebca8125ae07a88a2b67d4e62b5","source_sha256":"fd68bad4c1fee98dd1b2511884b585fb1f14265d4c5693d0492a25dd66e73dde","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-171/rev3/json/NIST_SP800-171_rev3_catalog.json","version_id":"ver_e823fd303d024a79cf4c1bfb"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"d1b5fd2619a4d3fc8ba23f7c88e69709f8e0a39ff2cf1e9a6aabf4fd7932c5b0","unstructured":"yes"} */ /// Time at which the native credential owner completed the observation.
    pub observed_at: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"dd93c1339633960c7aa31c19d5123fd10e31f0e46144b837e6f9f2676ad3471b","unstructured":"yes"} */ #[serde(default)]
    pub scopes: Vec<String>,
}

/// Runtime options consumed by native Antigravity generation requests.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-opdbus-exact-json-schema" = true))]
pub struct ConfigureInput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"cc11f5463fd3e1ed38272e68f47a789ca1b9d545b4a4da7be599ff948b5c0fab","unstructured":"no"} */ /// Revision of the shared Antigravity runtime document; zero means absent.
    pub expected_revision: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"6d5b243529598443ea6667389a45ebcf2c4a3e579ae6c8d466659928a206404c","unstructured":"unresolved"} */ /// `gemini` or `openai_compatible`.
    #[schemars(regex(pattern = "^(gemini|openai_compatible)$"))]
    pub provider: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"b7ea4327c1ef0f8cf1150662f05209a3a8cb1a13f3c097bf363e9ff9a78b2a26","unstructured":"yes"} */ /// HTTPS provider base URL, or a loopback HTTP URL for a local bridge.
    pub base_url: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"6c63fa32ee26d046ae5263cb3bdad7d7b275a004a7c8278e145ce08da3b47c99","unstructured":"yes"} */ /// Provider model used when a request does not explicitly select one.
    #[schemars(length(min = 1, max = 256), regex(pattern = "^[A-Za-z0-9._-]+$"))]
    pub selected_model: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-opdbus-exact-json-schema" = true))]
pub struct ConfigureOutput {
    pub revision: u64,
    pub provider: String,
    pub base_url: String,
    pub selected_model: String,
}

fn default_llm_plugin() -> String {
    "threetched".to_string()
}

fn default_provider_route() -> String {
    "gemini".to_string()
}

/// Top-level Antigravity Chat state.
///
/// Gemini model catalog is **not** owned here — resolve via `llm_plugin` +
/// `provider_route` (default `threetched` / `gemini`). This plugin
/// holds the native bridge observation, sanitized auth, and selected model id.
#[derive(Debug, Clone, Serialize, Deserialize, Default, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.software.plugin.antigravity-chat.schema@v1"))]
#[schemars(extend("x-oscal-category" = "llm"))]
pub struct AntigravityChatState {
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.antigravity-chat.status@v1"))]
    pub status: String,
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.antigravity-chat.bridge@v1"))]
    pub bridge: NativeBridgeStatus,
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.antigravity-chat.auth@v1"))]
    pub auth: super::antigravity::AntigravityAuthStatus,
    /// Plugin that owns the model catalog (default threetched).
    #[serde(default = "default_llm_plugin")]
    #[schemars(
        description = "Generation/catalog plugin Antigravity delegates to for models (default threetched). Catalog lives there; this plugin holds no Gemini model list.",
        example = &"threetched",
        extend("x-oscal-subid" = "mut.software.antigravity-chat.llm-plugin@v1")
    )]
    pub llm_plugin: String,
    /// Provider route inside `llm_plugin` (default gemini).
    #[serde(default = "default_provider_route")]
    #[schemars(
        description = "Provider route on llm_plugin for the Gemini catalog (default gemini).",
        example = &"gemini",
        extend("x-oscal-subid" = "mut.software.antigravity-chat.provider-route@v1")
    )]
    pub provider_route: String,
    /// Session-selected model id from the delegated catalog; empty = provider default.
    #[serde(default)]
    #[schemars(
        description = "Selected model id from the delegated catalog. Empty falls back to the provider default. Not a local catalog entry.",
        extend("x-oscal-subid" = "mut.software.antigravity-chat.selected-model@v1")
    )]
    pub selected_model: String,
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "sch.software.antigravity-chat.config@v1"))]
    pub config: ChatConfig,
}

pub struct AntigravityChatPlugin;

impl Default for AntigravityChatPlugin {
    fn default() -> Self {
        Self
    }
}

impl AntigravityChatPlugin {
    pub fn new() -> Self {
        Self
    }

    pub fn current_state() -> AntigravityChatState {
        AntigravityChatState {
            status: "declared".to_string(),
            bridge: NativeBridgeStatus::default(),
            auth: super::antigravity::AntigravityAuthStatus::default(),
            llm_plugin: default_llm_plugin(),
            provider_route: default_provider_route(),
            selected_model: String::new(),
            config: ChatConfig {
                provider: "gemini".to_string(),
                base_url: "https://generativelanguage.googleapis.com/v1beta".to_string(),
            },
        }
    }
}

#[async_trait]
impl StatePlugin for AntigravityChatPlugin {
    fn name(&self) -> &str {
        "antigravity_chat"
    }
    fn version(&self) -> &str {
        "2.0.0"
    }
    fn schema(&self) -> Option<PluginSchema> {
        let mut schema = antigravity_chat_schema();
        super::common::oscal::ensure_category_metadata_fields(&mut schema);
        Some(schema.subsidiary(|_| false))
    }
    async fn calculate_diff(&self, _current: &Value, _desired: &Value) -> Result<StateDiff> {
        anyhow::bail!("antigravity_chat reconciliation has no authoritative bridge backend")
    }
    async fn apply_state(&self, _diff: &StateDiff) -> Result<ApplyResult> {
        anyhow::bail!("antigravity_chat apply has no authoritative bridge backend")
    }
    async fn verify_state(&self, _desired: &Value) -> Result<bool> {
        anyhow::bail!("antigravity_chat verification requires bridge readback")
    }
    async fn create_checkpoint(&self) -> Result<Checkpoint> {
        anyhow::bail!("antigravity_chat has no authoritative checkpoint owner")
    }
    async fn rollback(&self, _checkpoint: &Checkpoint) -> Result<()> {
        anyhow::bail!("antigravity_chat has no authoritative rollback owner")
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

pub(crate) fn antigravity_chat_schema() -> PluginSchema {
    let root = serde_json::to_value(schemars::schema_for!(AntigravityChatState))
        .expect("schemars schema serializes to JSON");
    let mut schema = super::schemars_adapter::plugin_schema_from_json(
        "antigravity_chat",
        "2.0.0",
        "Antigravity Chat — native Google credential and OpenAI-compatible bridge control; model catalog delegated to threetched",
        &root,
    );

    use super::plugin_scaffold_helpers::{EmptyInput, method_decl_from_schemars_with_output};
    use op_state_store::SideEffect;

    #[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
    #[schemars(extend("x-opdbus-exact-json-schema" = true))]
    pub struct GetBridgeStatusOutput {
        pub bridge: NativeBridgeStatus,
    }
    #[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
    #[schemars(extend("x-opdbus-exact-json-schema" = true))]
    pub struct RefreshTokenOutput {
        pub token: TokenRefreshReceipt,
    }

    // Model catalog remains owned by llm_plugin/provider_route. These methods
    // control and observe only the concrete provider bridge and credential owner.
    schema.methods.insert(
        "get_bridge_status".to_string(),
        method_decl_from_schemars_with_output::<EmptyInput, GetBridgeStatusOutput>(
            "get_bridge_status",
            SideEffect::Read,
            true,
            "antigravity_chat.read",
            "obs.software.antigravity-chat.bridge.status.get@v1",
        ),
    );
    schema.methods.insert(
        "refresh_token".to_string(),
        method_decl_from_schemars_with_output::<EmptyInput, RefreshTokenOutput>(
            "refresh_token",
            SideEffect::Mutation,
            false,
            "antigravity_chat.write",
            "mut.software.antigravity-chat.auth.token.refresh@v1",
        ),
    );
    schema.methods.insert(
        "configure".to_string(),
        method_decl_from_schemars_with_output::<ConfigureInput, ConfigureOutput>(
            "configure",
            SideEffect::Mutation,
            false,
            "antigravity_chat.write",
            "mut.software.antigravity-chat.config.set@v1",
        ),
    );
    schema.capabilities.insert(
        "antigravity_chat.read".to_string(),
        op_state_store::CapabilityDecl {
            id: "antigravity_chat.read".to_string(),
            description: "Grants bounded native bridge model readback.".to_string(),
        },
    );
    schema.capabilities.insert(
        "antigravity_chat.write".to_string(),
        op_state_store::CapabilityDecl {
            id: "antigravity_chat.write".to_string(),
            description:
                "Grants revisioned provider configuration and native Google token refresh."
                    .to_string(),
        },
    );

    schema
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state_plugins::common::oscal::validate_subid;
    use serde_json::Value as JVal;

    #[test]
    fn schema_is_schemars_seeded_and_typed() {
        let schema = antigravity_chat_schema();
        assert_eq!(schema.name, "antigravity_chat");
        assert_eq!(schema.version, "2.0.0");
        assert!(schema.fields.contains_key("status"));
        assert!(schema.fields.contains_key("bridge"));
        assert!(schema.fields.contains_key("auth"));
        assert!(schema.fields.contains_key("llm_plugin"));
        assert!(schema.fields.contains_key("provider_route"));
        assert!(schema.fields.contains_key("selected_model"));
        assert!(schema.fields.contains_key("config"));
        assert!(!schema.fields.contains_key("models"));
        assert!(!schema.methods.contains_key("list_models"));
    }

    #[test]
    fn all_subids_are_valid() {
        let raw = serde_json::to_value(schemars::schema_for!(AntigravityChatState)).unwrap();
        let mut subids = Vec::new();
        collect_subids(&raw, &mut subids);
        assert!(
            !subids.is_empty(),
            "expected at least one x-oscal-subid in the derived schema"
        );
        for subid in subids {
            validate_subid(&subid).unwrap_or_else(|e| panic!("invalid subid {subid}: {e}"));
        }
    }

    #[tokio::test]
    async fn generic_lifecycle_never_returns_a_false_receipt() {
        let plugin = AntigravityChatPlugin::new();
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
}

// Self-registration: the plugin registry discovers this via inventory
// (single source of the catalog; no central dispatch list).
inventory::submit! {
    crate::default_registry::PluginReg::new("antigravity_chat", |_ctx| std::sync::Arc::new(AntigravityChatPlugin::new()))
}

// Source-owned Jev field context. Candidate classifications require review.
inventory::submit! {
    op_blob::field_context::PluginFieldContexts {
        plugin_id: "antigravity_chat",
        contract_sha256: "bbb79e52f758e73ffad6e19dc49d0309b55c4cf3997e15488b169a5bc1f73c1b",
        annotations_json: r####"{
"group#f0af24e825f76bead1bc2fe3bbe64350a0df2fb4a39a3cab2ae00ed3fee4f8be":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f0af24e825f76bead1bc2fe3bbe64350a0df2fb4a39a3cab2ae00ed3fee4f8be","unstructured":"yes","targets":["state#/fields/config/field_type/object/provider"]},
"group#a776788e82eab66f0544af9eeb5a552c2d5e318b570bd1d225b62e8751167464":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a776788e82eab66f0544af9eeb5a552c2d5e318b570bd1d225b62e8751167464","unstructured":"yes","targets":["state#/fields/config/field_type/object/base_url"]},
"group#850b2db5b15d04488739200e3e00046da5f37219a981a827f81c8ad8402aa598":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"850b2db5b15d04488739200e3e00046da5f37219a981a827f81c8ad8402aa598","unstructured":"yes","targets":["method_result:get_bridge_status#/methods/get_bridge_status/returns/$defs/NativeBridgeStatus/properties/url"]},
"group#5aeef386382d1c3d68e95e3b5c0502c3255767edee546240afc675f0ff7615f7":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"5aeef386382d1c3d68e95e3b5c0502c3255767edee546240afc675f0ff7615f7","unstructured":"no","targets":["method_result:get_bridge_status#/methods/get_bridge_status/returns/$defs/NativeBridgeStatus/properties/reachable"]},
"group#26c9697ffb3f27e072a08b2e892283dcaec0deeedf1847a3e87299ac726c8521":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"26c9697ffb3f27e072a08b2e892283dcaec0deeedf1847a3e87299ac726c8521","unstructured":"no","targets":["method_result:get_bridge_status#/methods/get_bridge_status/returns/$defs/NativeBridgeStatus/properties/http_status"]},
"group#88ea9d80e22a8cdb4da90de295c73637482beb1b6fe50725e9ed2f5dd6e44230":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"88ea9d80e22a8cdb4da90de295c73637482beb1b6fe50725e9ed2f5dd6e44230","unstructured":"yes","targets":["method_result:get_bridge_status#/methods/get_bridge_status/returns/$defs/NativeBridgeStatus/properties/model_ids"]},
"group#b5f3e37a45ffbffda03251825e2fe061cede4313959d0dc369d36074200d5da3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"b5f3e37a45ffbffda03251825e2fe061cede4313959d0dc369d36074200d5da3","unstructured":"yes","targets":["method_result:get_bridge_status#/methods/get_bridge_status/returns/$defs/NativeBridgeStatus/properties/checked_at"]},
"group#83acd0e37aa3b1e9646f1c9cb1ccfb21e723d9a3f103d51ea35b72ad77d74a2c":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_35f5eb891275eba8d69849ee_structured-v2_2392","chunk_sha256":"1b021b65ed472d9a0083f7762aa48bd4d5fa1280cb0d2fc4264f54ba9681c1f5","source_sha256":"9ada1f640b91072b96ffed1fd469cbef62fab4a4b53817088c603c2a7111f6ff","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_35f5eb891275eba8d69849ee"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"credential","source_fingerprint":"83acd0e37aa3b1e9646f1c9cb1ccfb21e723d9a3f103d51ea35b72ad77d74a2c","unstructured":"yes","targets":["method_result:refresh_token#/methods/refresh_token/returns/$defs/TokenRefreshReceipt/properties/credential_type"]},
"group#e07d6a2f56eee43269deacd1ed80044bc3152387f2b47a2e2ff89b95033fbba0":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_5220","chunk_sha256":"2aa7f4cd332c9b6c3710284298fe2a4819b4de25de6bfd0c1d250eddc3543e63","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"e07d6a2f56eee43269deacd1ed80044bc3152387f2b47a2e2ff89b95033fbba0","unstructured":"no","targets":["method_result:refresh_token#/methods/refresh_token/returns/$defs/TokenRefreshReceipt/properties/token_available"]},
"group#d1b5fd2619a4d3fc8ba23f7c88e69709f8e0a39ff2cf1e9a6aabf4fd7932c5b0":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_e823fd303d024a79cf4c1bfb_structured-v3_347","chunk_sha256":"d39e4794cbddadd0f13b367fb17f10785285bebca8125ae07a88a2b67d4e62b5","source_sha256":"fd68bad4c1fee98dd1b2511884b585fb1f14265d4c5693d0492a25dd66e73dde","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-171/rev3/json/NIST_SP800-171_rev3_catalog.json","version_id":"ver_e823fd303d024a79cf4c1bfb"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"d1b5fd2619a4d3fc8ba23f7c88e69709f8e0a39ff2cf1e9a6aabf4fd7932c5b0","unstructured":"yes","targets":["method_result:refresh_token#/methods/refresh_token/returns/$defs/TokenRefreshReceipt/properties/observed_at"]},
"group#dd93c1339633960c7aa31c19d5123fd10e31f0e46144b837e6f9f2676ad3471b":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"dd93c1339633960c7aa31c19d5123fd10e31f0e46144b837e6f9f2676ad3471b","unstructured":"yes","targets":["method_result:refresh_token#/methods/refresh_token/returns/$defs/TokenRefreshReceipt/properties/scopes"]},
"group#cc11f5463fd3e1ed38272e68f47a789ca1b9d545b4a4da7be599ff948b5c0fab":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"cc11f5463fd3e1ed38272e68f47a789ca1b9d545b4a4da7be599ff948b5c0fab","unstructured":"no","targets":["method_input:configure#/methods/configure/args/properties/expected_revision"]},
"group#6d5b243529598443ea6667389a45ebcf2c4a3e579ae6c8d466659928a206404c":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"6d5b243529598443ea6667389a45ebcf2c4a3e579ae6c8d466659928a206404c","unstructured":"unresolved","targets":["method_input:configure#/methods/configure/args/properties/provider"]},
"group#b7ea4327c1ef0f8cf1150662f05209a3a8cb1a13f3c097bf363e9ff9a78b2a26":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"b7ea4327c1ef0f8cf1150662f05209a3a8cb1a13f3c097bf363e9ff9a78b2a26","unstructured":"yes","targets":["method_input:configure#/methods/configure/args/properties/base_url"]},
"group#6c63fa32ee26d046ae5263cb3bdad7d7b275a004a7c8278e145ce08da3b47c99":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"6c63fa32ee26d046ae5263cb3bdad7d7b275a004a7c8278e145ce08da3b47c99","unstructured":"yes","targets":["method_input:configure#/methods/configure/args/properties/selected_model"]},
"group#6bd77102591fdea046570a7c4870f2d8bbf576791b0924391feab79eedf1f1ba":{"direct_pii":"unresolved","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_4745","chunk_sha256":"3628c2ffc33f46ecf832c05a973c950f0a18c6729bd6e978fdc40eef73647caf","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"6bd77102591fdea046570a7c4870f2d8bbf576791b0924391feab79eedf1f1ba","unstructured":"yes","targets":["state#/fields/actor_id"]},
"group#ab0cc89a4d00d9a7e122b165b83f180d67cf51f79868146ac1368b33402267af":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ab0cc89a4d00d9a7e122b165b83f180d67cf51f79868146ac1368b33402267af","unstructured":"yes","targets":["state#/fields/auth"]},
"group#521436a80df1b5dc6663844cf49bfc4c30d0bc10e47d3f55fa08e208f22096f1":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"521436a80df1b5dc6663844cf49bfc4c30d0bc10e47d3f55fa08e208f22096f1","unstructured":"yes","targets":["state#/fields/auth/field_type/json_schema"]},
"group#67a903c8227421b9652a531f7d5f0a2df8f3b0297f5479d50911d313716d5cfa":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"credential","source_fingerprint":"67a903c8227421b9652a531f7d5f0a2df8f3b0297f5479d50911d313716d5cfa","unstructured":"no","targets":["state#/fields/auth/field_type/json_schema/properties/credential_available"]},
"group#7c5f019ad9a04b058bf039b5c3ded0f83cc002d8341cee08aec5be1b544ae419":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7c5f019ad9a04b058bf039b5c3ded0f83cc002d8341cee08aec5be1b544ae419","unstructured":"yes","targets":["state#/fields/auth/field_type/json_schema/properties/credential_source"]},
"group#c32a768e4ed716a1a91415340cb905478facbbf62457d29d52a37f8f56c0793d":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"credential","source_fingerprint":"c32a768e4ed716a1a91415340cb905478facbbf62457d29d52a37f8f56c0793d","unstructured":"unresolved","targets":["state#/fields/auth/field_type/json_schema/properties/credential_type"]},
"group#888891f35115d3cd80ae2263c1979a066d16b9d80c168b045420c5c05825b801":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_5220","chunk_sha256":"2aa7f4cd332c9b6c3710284298fe2a4819b4de25de6bfd0c1d250eddc3543e63","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"credential","source_fingerprint":"888891f35115d3cd80ae2263c1979a066d16b9d80c168b045420c5c05825b801","unstructured":"no","targets":["state#/fields/auth/field_type/json_schema/properties/refreshable"]},
"group#92c6ce24621ac012566d481575f8484a83d8a77375650849b05485c279fa1061":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"92c6ce24621ac012566d481575f8484a83d8a77375650849b05485c279fa1061","unstructured":"yes","targets":["state#/fields/auth/field_type/json_schema/properties/scopes"]},
"group#1576cedb173bad64f6f7c854e898b9f9ea6dcf4cc9cc327ede308dd949281c23":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1576cedb173bad64f6f7c854e898b9f9ea6dcf4cc9cc327ede308dd949281c23","unstructured":"yes","targets":["state#/fields/auth/field_type/json_schema/properties/scopes/items"]},
"group#1778f336d4c7247ae3dbd05bafee79329f66279cbc1f0bb159f765433b479b20":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1778f336d4c7247ae3dbd05bafee79329f66279cbc1f0bb159f765433b479b20","unstructured":"yes","targets":["state#/fields/bridge"]},
"group#774a857a4c84c3e5c79b8b4b5823160e30ed600ce8418c7a38a0e9fff579d517":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"774a857a4c84c3e5c79b8b4b5823160e30ed600ce8418c7a38a0e9fff579d517","unstructured":"yes","targets":["state#/fields/bridge/field_type/json_schema"]},
"group#65934d79c737b9c7ef22c66c8c2e3eeac30be7d07711d0e9add5c8e91adee96b":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_5110e9346585a29f0d050ece_structured-v3_5","chunk_sha256":"f5475036676c43e0513e903433a9796f37baafe328dcc7982e6d912bac3f6e63","source_sha256":"99350de5e6f86864691ff87091a5ef07c0698abc1f5511e026a83c2a1f56b36e","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/docs/reference/third-party-result-schema-IBM-SCC.md","version_id":"ver_5110e9346585a29f0d050ece"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"65934d79c737b9c7ef22c66c8c2e3eeac30be7d07711d0e9add5c8e91adee96b","unstructured":"yes","targets":["state#/fields/bridge/field_type/json_schema/properties/checked_at"]},
"group#9b85f97ea3774e57c1ace35d9dae2d5485e57ec0c7d090401549ae9fb70a9f95":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"9b85f97ea3774e57c1ace35d9dae2d5485e57ec0c7d090401549ae9fb70a9f95","unstructured":"no","targets":["state#/fields/bridge/field_type/json_schema/properties/http_status"]},
"group#3aaf3a2940fd195c4fc6b17c52211bb1a29f56e6aa111d6f3ed86f873fa624aa":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3aaf3a2940fd195c4fc6b17c52211bb1a29f56e6aa111d6f3ed86f873fa624aa","unstructured":"yes","targets":["state#/fields/bridge/field_type/json_schema/properties/model_ids"]},
"group#15d9ec8a8b9260dc2f4b85e02c2bd8ed36e17ea49fd7ee8c5f059a266bf7643a":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"15d9ec8a8b9260dc2f4b85e02c2bd8ed36e17ea49fd7ee8c5f059a266bf7643a","unstructured":"yes","targets":["state#/fields/bridge/field_type/json_schema/properties/model_ids/items"]},
"group#0ed4f402d7b9f2f87b139de623e9ba60716f33e52d565e8139ee65b11f3d6900":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0ed4f402d7b9f2f87b139de623e9ba60716f33e52d565e8139ee65b11f3d6900","unstructured":"no","targets":["state#/fields/bridge/field_type/json_schema/properties/reachable"]},
"group#5abf4e76fd0a63d307479f09fc4e30bbf4e99c98941fa86e6a45f74b650cbb5f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"5abf4e76fd0a63d307479f09fc4e30bbf4e99c98941fa86e6a45f74b650cbb5f","unstructured":"yes","targets":["state#/fields/bridge/field_type/json_schema/properties/url"]},
"group#a0d89ed10d6b7295d4bb10a2d2a3e9aaaf20dd7068f87760d23929622cbcee91":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"a0d89ed10d6b7295d4bb10a2d2a3e9aaaf20dd7068f87760d23929622cbcee91","unstructured":"yes","targets":["state#/fields/capability_id"]},
"group#dd0d2375d4e5105a1ebbbd27ac54c33d0973501820166641a8dfe341459dd1ea":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dd0d2375d4e5105a1ebbbd27ac54c33d0973501820166641a8dfe341459dd1ea","unstructured":"yes","targets":["state#/fields/config"]},
"group#6fc5607e3eff82a4e84745b406e12bda15dc4ed37afd0fa0f4e0f660c5baf5e3":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"6fc5607e3eff82a4e84745b406e12bda15dc4ed37afd0fa0f4e0f660c5baf5e3","unstructured":"yes","targets":["state#/fields/llm_plugin"]},
"group#b4be3983a6a236c138d7f93c2fab845586d9e6bd5516a7c7b154fcc1a32244b2":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"b4be3983a6a236c138d7f93c2fab845586d9e6bd5516a7c7b154fcc1a32244b2","unstructured":"yes","targets":["state#/fields/provider_route"]},
"group#65a8fee767a7e263f4ccc4c29c482b152a5cb19b9de085a720454d83c9a0efe5":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"65a8fee767a7e263f4ccc4c29c482b152a5cb19b9de085a720454d83c9a0efe5","unstructured":"yes","targets":["state#/fields/selected_model"]},
"group#f937389b5f15ea1ef37fd085272a97b601edbad2f6b01ce42e7d179274786331":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"f937389b5f15ea1ef37fd085272a97b601edbad2f6b01ce42e7d179274786331","unstructured":"yes","targets":["state#/fields/status"]},
"group#e1bebdf5aabc35b4ee0eda15f3638f6bac62e1d77754b898e21a499173fefd78":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"e1bebdf5aabc35b4ee0eda15f3638f6bac62e1d77754b898e21a499173fefd78","unstructured":"yes","targets":["method_input:configure#/methods/configure/args"]},
"group#6641356efe29fe64819a4c45ecf476ffc0ccef20569de429e01cffe836308223":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6641356efe29fe64819a4c45ecf476ffc0ccef20569de429e01cffe836308223","unstructured":"yes","targets":["method_result:configure#/methods/configure/returns"]},
"group#10720a35776af3fe3f34647ff28204411a6c28691c36ef88acddd20a9e8ff106":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"10720a35776af3fe3f34647ff28204411a6c28691c36ef88acddd20a9e8ff106","unstructured":"yes","targets":["method_result:configure#/methods/configure/returns/properties/base_url"]},
"group#6cc8a3dde3aabd62b130cd3db06874fce11fdbf876bce0ae2e8493560483d556":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6cc8a3dde3aabd62b130cd3db06874fce11fdbf876bce0ae2e8493560483d556","unstructured":"yes","targets":["method_result:configure#/methods/configure/returns/properties/provider"]},
"group#b7c6601b1103f043973c878d1f03a6ab038b218be9a5c0c690735294578968be":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"b7c6601b1103f043973c878d1f03a6ab038b218be9a5c0c690735294578968be","unstructured":"no","targets":["method_result:configure#/methods/configure/returns/properties/revision"]},
"group#0f504c651327f7b413115b92c57917849ed329d6edaf89039bb66248e6093bd3":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"0f504c651327f7b413115b92c57917849ed329d6edaf89039bb66248e6093bd3","unstructured":"yes","targets":["method_result:configure#/methods/configure/returns/properties/selected_model"]},
"group#f71d4498b5f00090b48ff9a530b1d58058075e9c7174d5d8e4502b0917152597":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f71d4498b5f00090b48ff9a530b1d58058075e9c7174d5d8e4502b0917152597","unstructured":"yes","targets":["method_input:get_bridge_status#/methods/get_bridge_status/args"]},
"group#8c3f466a94c93f6f25563a759b788b8ca5ac11afd4dc57358736e1d665e3a39a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8c3f466a94c93f6f25563a759b788b8ca5ac11afd4dc57358736e1d665e3a39a","unstructured":"yes","targets":["method_result:get_bridge_status#/methods/get_bridge_status/returns"]},
"group#85676cce27974d068bce2d74893d9b785dc1a120f8020dba16ccf03b9ded6a28":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"85676cce27974d068bce2d74893d9b785dc1a120f8020dba16ccf03b9ded6a28","unstructured":"unresolved","targets":["method_result:get_bridge_status#/methods/get_bridge_status/returns/$defs/NativeBridgeStatus"]},
"group#afdaae55a9670d119392720c8b6c5f30aa369d90b807f9078c8a6ee4576f6d47":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"afdaae55a9670d119392720c8b6c5f30aa369d90b807f9078c8a6ee4576f6d47","unstructured":"yes","targets":["method_result:get_bridge_status#/methods/get_bridge_status/returns/$defs/NativeBridgeStatus/properties/model_ids/items"]},
"group#3b1b69840365912fa21eb15ba658851065d85a05f51d9fba497efacdbfaeb205":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3b1b69840365912fa21eb15ba658851065d85a05f51d9fba497efacdbfaeb205","unstructured":"unresolved","targets":["method_result:get_bridge_status#/methods/get_bridge_status/returns/properties/bridge"]},
"group#44f8d07975d98ff13d01854c8ef54e69d6e5dbbf2582045c74cf4e08ce99ad02":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"44f8d07975d98ff13d01854c8ef54e69d6e5dbbf2582045c74cf4e08ce99ad02","unstructured":"yes","targets":["method_input:refresh_token#/methods/refresh_token/args"]},
"group#8b20101cd642e2574b4e13ea4f339accf91c8b819f0c4321523be7352e850e36":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8b20101cd642e2574b4e13ea4f339accf91c8b819f0c4321523be7352e850e36","unstructured":"yes","targets":["method_result:refresh_token#/methods/refresh_token/returns"]},
"group#c0d8b788a1b041d434ea230ddc7a0ac385c5e72158608a3a84e4d3b800061b7d":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c0d8b788a1b041d434ea230ddc7a0ac385c5e72158608a3a84e4d3b800061b7d","unstructured":"yes","targets":["method_result:refresh_token#/methods/refresh_token/returns/$defs/TokenRefreshReceipt"]},
"group#736aeac9d3f3a152b08a1fad96d06312c7f0cec4e335d4136406e7c631eb2754":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"736aeac9d3f3a152b08a1fad96d06312c7f0cec4e335d4136406e7c631eb2754","unstructured":"yes","targets":["method_result:refresh_token#/methods/refresh_token/returns/$defs/TokenRefreshReceipt/properties/scopes/items"]},
"group#28d565d391338c25712f80af5f3f23f0a41ffa88b1bca44dd32f84873f25db41":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"28d565d391338c25712f80af5f3f23f0a41ffa88b1bca44dd32f84873f25db41","unstructured":"yes","targets":["method_result:refresh_token#/methods/refresh_token/returns/properties/token"]}
}"####,
    }
}
// End source-owned Jev field context.
