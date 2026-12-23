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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"application_component","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"260e754bb3873182cc47344728356b33870bd84f285595f04fb20fbde2e526ff","st":[19,870,3],"unstructured":"yes","semantic_type_hint":"enum_discriminator"} */ /// Provider protocol selected by the durable runtime owner.
    #[serde(default = "default_provider_route")]
    #[schemars(extend("x-oscal-subid" = "mut.software.antigravity-chat.config-provider@v1"))]
    pub provider: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"application_component","ip":[20,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"ab54660ff05c22c9e5eda07fe8098c697d48f9e473cb1ac945ae01609fae7ae3","st":[71,1000,3],"unstructured":"yes","semantic_type_hint":"uri"} */ /// Base URL consumed by native provider requests.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.antigravity-chat.config-base-url@v1"))]
    pub base_url: String,
}

/// Bounded native readback from an OpenAI-compatible `/v1/models` endpoint.
#[derive(Debug, Clone, Serialize, Deserialize, Default, schemars::JsonSchema)]
#[schemars(extend("x-opdbus-exact-json-schema" = true))]
pub struct NativeBridgeStatus {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"infrastructure","ip":[20,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2f3d6c0f735e50372ca7dd3c61e008e06803b297d286ddd729bd9a76d97d93af","st":[71,960,1],"unstructured":"yes","semantic_type_hint":"uri"} */ pub url: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"8c0e3bddd59e516b11d9992e117d6419c0d24a809bec377b583ffa9c802121b8","st":[1,980,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ pub reachable: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c8af03579d3743a76dcfdf92b51591a7975247f4ff593015c6c1a3151522c900","st":[30,500,3],"unstructured":"no","semantic_type_hint":"unknown"} */ pub http_status: u16,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"application_component","ip":[20,980],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6e22ad2e73eba2fc6fca137fe813a3fa5738000a0e6b91f1d150ff7c2a1c3658","st":[3,880,3],"unstructured":"yes","semantic_type_hint":"collection"} */ #[serde(default)]
    pub model_ids: Vec<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"infrastructure","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"71ede58733ac6f4e05622e6bb7ae5673076a23cec703e4e88fb2d599b4e9f68f","st":[68,950,3],"unstructured":"yes","semantic_type_hint":"timestamp"} */ pub checked_at: String,
}

/// Sanitized receipt from the Google credential owner.
#[derive(Debug, Clone, Serialize, Deserialize, Default, schemars::JsonSchema)]
#[schemars(extend("x-opdbus-exact-json-schema" = true))]
pub struct TokenRefreshReceipt {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_35f5eb891275eba8d69849ee_structured-v2_2392","chunk_sha256":"1b021b65ed472d9a0083f7762aa48bd4d5fa1280cb0d2fc4264f54ba9681c1f5","source_sha256":"9ada1f640b91072b96ffed1fd469cbef62fab4a4b53817088c603c2a7111f6ff","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_35f5eb891275eba8d69849ee"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"credential","source_fingerprint":"9c8abb21c887428720256b81b2c0ed877196febb78520c3a640d78b55d0b8bd9","st":[19,860,3],"unstructured":"yes","semantic_type_hint":"enum_discriminator"} */ pub credential_type: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_5220","chunk_sha256":"2aa7f4cd332c9b6c3710284298fe2a4819b4de25de6bfd0c1d250eddc3543e63","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":990,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"d99bebb63078ee21a384fd8dc2730fdaa08343454158eaccf8bf4dded00b7d0e","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// A valid access token was obtained and discarded without disclosure.
    pub token_available: bool,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_e823fd303d024a79cf4c1bfb_structured-v3_347","chunk_sha256":"d39e4794cbddadd0f13b367fb17f10785285bebca8125ae07a88a2b67d4e62b5","source_sha256":"fd68bad4c1fee98dd1b2511884b585fb1f14265d4c5693d0492a25dd66e73dde","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-171/rev3/json/NIST_SP800-171_rev3_catalog.json","version_id":"ver_e823fd303d024a79cf4c1bfb"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":870,"context":"identity_access","pii":[480,520]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"370cbbd50e427b06e4b7aa172664635547248958b274bbdc60fe0b63c0bf7eb8","st":[68,960,3],"unstructured":"yes","semantic_type_hint":"timestamp"} */ /// Time at which the native credential owner completed the observation.
    pub observed_at: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"identity_access","ip":[10,990],"pii":[150,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"33f13d963786ef9342ad95fc58ba87a900c5ab96b9651fc899b9d41bfc3a0b66","st":[3,680,3],"unstructured":"yes","semantic_type_hint":"collection"} */ #[serde(default)]
    pub scopes: Vec<String>,
}

/// Runtime options consumed by native Antigravity generation requests.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-opdbus-exact-json-schema" = true))]
pub struct ConfigureInput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"application_component","ip":[20,980],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"516367fb338070abb4b6a6e2b55f41e9f9dd9adf7f16f96328d962aa30a44b43","st":[76,960,3],"unstructured":"no","semantic_type_hint":"version"} */ /// Revision of the shared Antigravity runtime document; zero means absent.
    pub expected_revision: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"application_component","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"762ae4de255185a90bf60ce525b6bc06c3bf3dbada7f9bc0426a1c46dd323b61","st":[19,980,3],"unstructured":"unresolved","semantic_type_hint":"enum_discriminator"} */ /// `gemini` or `openai_compatible`.
    #[schemars(regex(pattern = "^(gemini|openai_compatible)$"))]
    pub provider: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"application_component","ip":[30,980],"pii":[200,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"1a42c4b1e5ef0d4bb2a1c515d665185d514fd637c273c22499061976b17a1f42","st":[71,1000,3],"unstructured":"yes","semantic_type_hint":"uri"} */ /// HTTPS provider base URL, or a loopback HTTP URL for a local bridge.
    pub base_url: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"application_component","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"05c3c0d9776ad87f381e719bdac7f75b1910520a04d49df496e43499f37ec9bd","st":[57,850,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Provider model used when a request does not explicitly select one.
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
"group#260e754bb3873182cc47344728356b33870bd84f285595f04fb20fbde2e526ff":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"application_component","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"260e754bb3873182cc47344728356b33870bd84f285595f04fb20fbde2e526ff","st":[19,870,3],"unstructured":"yes","targets":["state#/fields/config/field_type/object/provider"]},
"group#ab54660ff05c22c9e5eda07fe8098c697d48f9e473cb1ac945ae01609fae7ae3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"application_component","ip":[20,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"ab54660ff05c22c9e5eda07fe8098c697d48f9e473cb1ac945ae01609fae7ae3","st":[71,1000,3],"unstructured":"yes","targets":["state#/fields/config/field_type/object/base_url"]},
"group#2f3d6c0f735e50372ca7dd3c61e008e06803b297d286ddd729bd9a76d97d93af":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"infrastructure","ip":[20,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2f3d6c0f735e50372ca7dd3c61e008e06803b297d286ddd729bd9a76d97d93af","st":[71,960,1],"unstructured":"yes","targets":["method_result:get_bridge_status#/methods/get_bridge_status/returns/$defs/NativeBridgeStatus/properties/url"]},
"group#8c0e3bddd59e516b11d9992e117d6419c0d24a809bec377b583ffa9c802121b8":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"8c0e3bddd59e516b11d9992e117d6419c0d24a809bec377b583ffa9c802121b8","st":[1,980,3],"unstructured":"no","targets":["method_result:get_bridge_status#/methods/get_bridge_status/returns/$defs/NativeBridgeStatus/properties/reachable"]},
"group#c8af03579d3743a76dcfdf92b51591a7975247f4ff593015c6c1a3151522c900":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c8af03579d3743a76dcfdf92b51591a7975247f4ff593015c6c1a3151522c900","st":[30,500,3],"unstructured":"no","targets":["method_result:get_bridge_status#/methods/get_bridge_status/returns/$defs/NativeBridgeStatus/properties/http_status"]},
"group#6e22ad2e73eba2fc6fca137fe813a3fa5738000a0e6b91f1d150ff7c2a1c3658":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"application_component","ip":[20,980],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6e22ad2e73eba2fc6fca137fe813a3fa5738000a0e6b91f1d150ff7c2a1c3658","st":[3,880,3],"unstructured":"yes","targets":["method_result:get_bridge_status#/methods/get_bridge_status/returns/$defs/NativeBridgeStatus/properties/model_ids"]},
"group#71ede58733ac6f4e05622e6bb7ae5673076a23cec703e4e88fb2d599b4e9f68f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"infrastructure","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"71ede58733ac6f4e05622e6bb7ae5673076a23cec703e4e88fb2d599b4e9f68f","st":[68,950,3],"unstructured":"yes","targets":["method_result:get_bridge_status#/methods/get_bridge_status/returns/$defs/NativeBridgeStatus/properties/checked_at"]},
"group#9c8abb21c887428720256b81b2c0ed877196febb78520c3a640d78b55d0b8bd9":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_35f5eb891275eba8d69849ee_structured-v2_2392","chunk_sha256":"1b021b65ed472d9a0083f7762aa48bd4d5fa1280cb0d2fc4264f54ba9681c1f5","source_sha256":"9ada1f640b91072b96ffed1fd469cbef62fab4a4b53817088c603c2a7111f6ff","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_35f5eb891275eba8d69849ee"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"credential","source_fingerprint":"9c8abb21c887428720256b81b2c0ed877196febb78520c3a640d78b55d0b8bd9","st":[19,860,3],"unstructured":"yes","targets":["method_result:refresh_token#/methods/refresh_token/returns/$defs/TokenRefreshReceipt/properties/credential_type"]},
"group#d99bebb63078ee21a384fd8dc2730fdaa08343454158eaccf8bf4dded00b7d0e":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_5220","chunk_sha256":"2aa7f4cd332c9b6c3710284298fe2a4819b4de25de6bfd0c1d250eddc3543e63","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":990,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"d99bebb63078ee21a384fd8dc2730fdaa08343454158eaccf8bf4dded00b7d0e","st":[1,1000,3],"unstructured":"no","targets":["method_result:refresh_token#/methods/refresh_token/returns/$defs/TokenRefreshReceipt/properties/token_available"]},
"group#370cbbd50e427b06e4b7aa172664635547248958b274bbdc60fe0b63c0bf7eb8":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_e823fd303d024a79cf4c1bfb_structured-v3_347","chunk_sha256":"d39e4794cbddadd0f13b367fb17f10785285bebca8125ae07a88a2b67d4e62b5","source_sha256":"fd68bad4c1fee98dd1b2511884b585fb1f14265d4c5693d0492a25dd66e73dde","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-171/rev3/json/NIST_SP800-171_rev3_catalog.json","version_id":"ver_e823fd303d024a79cf4c1bfb"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":870,"context":"identity_access","pii":[480,520]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"370cbbd50e427b06e4b7aa172664635547248958b274bbdc60fe0b63c0bf7eb8","st":[68,960,3],"unstructured":"yes","targets":["method_result:refresh_token#/methods/refresh_token/returns/$defs/TokenRefreshReceipt/properties/observed_at"]},
"group#33f13d963786ef9342ad95fc58ba87a900c5ab96b9651fc899b9d41bfc3a0b66":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"identity_access","ip":[10,990],"pii":[150,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"33f13d963786ef9342ad95fc58ba87a900c5ab96b9651fc899b9d41bfc3a0b66","st":[3,680,3],"unstructured":"yes","targets":["method_result:refresh_token#/methods/refresh_token/returns/$defs/TokenRefreshReceipt/properties/scopes"]},
"group#516367fb338070abb4b6a6e2b55f41e9f9dd9adf7f16f96328d962aa30a44b43":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"application_component","ip":[20,980],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"516367fb338070abb4b6a6e2b55f41e9f9dd9adf7f16f96328d962aa30a44b43","st":[76,960,3],"unstructured":"no","targets":["method_input:configure#/methods/configure/args/properties/expected_revision"]},
"group#762ae4de255185a90bf60ce525b6bc06c3bf3dbada7f9bc0426a1c46dd323b61":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"application_component","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"762ae4de255185a90bf60ce525b6bc06c3bf3dbada7f9bc0426a1c46dd323b61","st":[19,980,3],"unstructured":"unresolved","targets":["method_input:configure#/methods/configure/args/properties/provider"]},
"group#1a42c4b1e5ef0d4bb2a1c515d665185d514fd637c273c22499061976b17a1f42":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"application_component","ip":[30,980],"pii":[200,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"1a42c4b1e5ef0d4bb2a1c515d665185d514fd637c273c22499061976b17a1f42","st":[71,1000,3],"unstructured":"yes","targets":["method_input:configure#/methods/configure/args/properties/base_url"]},
"group#05c3c0d9776ad87f381e719bdac7f75b1910520a04d49df496e43499f37ec9bd":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"application_component","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"05c3c0d9776ad87f381e719bdac7f75b1910520a04d49df496e43499f37ec9bd","st":[57,850,3],"unstructured":"yes","targets":["method_input:configure#/methods/configure/args/properties/selected_model"]},
"group#224e5fc79f2d4ab65d69433fd8a3dbb0239efa195d04dd3219cab7cda82615fe":{"direct_pii":"unresolved","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_4745","chunk_sha256":"3628c2ffc33f46ecf832c05a973c950f0a18c6729bd6e978fdc40eef73647caf","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":610,"context":"compliance_audit","pii":[1210,550]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"224e5fc79f2d4ab65d69433fd8a3dbb0239efa195d04dd3219cab7cda82615fe","st":[72,640,3],"unstructured":"yes","targets":["state#/fields/actor_id"]},
"group#e458f791061883fb6aec2cb09330c12787269e5a571bce9ff84ceabfca70a411":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"identity_access","ip":[10,990],"pii":[240,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e458f791061883fb6aec2cb09330c12787269e5a571bce9ff84ceabfca70a411","st":[65,910,3],"unstructured":"yes","targets":["state#/fields/auth"]},
"group#2c6ad7d5a90066d351f61934b422627a7a630bff5c79561428d51267d44b47b2":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"identity_access","ip":[10,990],"pii":[120,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2c6ad7d5a90066d351f61934b422627a7a630bff5c79561428d51267d44b47b2","st":[65,950,3],"unstructured":"yes","targets":["state#/fields/auth/field_type/json_schema"]},
"group#252709ba54cc0c9228fdd796275de105578954865c19e9b6de1567e049d4ae16":{"direct_pii":"no","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"identity_access","decisions":{"direct_pii":[940,2310],"linkable_pii":[940,2310],"secret":[970,2350]},"ip":[0,1000],"pii":[50,960]},"rubric":"field-context-v5-semantic-choice","secret":"no","semantic_role":"credential","source_fingerprint":"252709ba54cc0c9228fdd796275de105578954865c19e9b6de1567e049d4ae16","st":[1,1000,3],"unstructured":"no","targets":["state#/fields/auth/field_type/json_schema/properties/credential_available"]},
"group#0811280d3cf422463e67ae5c9cded8078584770d70bba6e349b7f5f2647b5c97":{"direct_pii":"no","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"identity_access","decisions":{"direct_pii":[950,2040],"linkable_pii":[950,2040],"secret":[960,2450]},"ip":[10,1000],"pii":[70,940]},"rubric":"field-context-v5-semantic-choice","secret":"no","semantic_role":"unresolved","source_fingerprint":"0811280d3cf422463e67ae5c9cded8078584770d70bba6e349b7f5f2647b5c97","st":[19,590,3],"unstructured":"yes","targets":["state#/fields/auth/field_type/json_schema/properties/credential_source"]},
"group#45fee785bc549276552860726042b4688dca76ed5f661d27ced4b63e51b31c8e":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"identity_access","decisions":{"secret":[920,2120]},"ip":[0,1000],"pii":[50,960]},"rubric":"field-context-v5-semantic-choice","secret":"no","semantic_role":"credential","source_fingerprint":"45fee785bc549276552860726042b4688dca76ed5f661d27ced4b63e51b31c8e","st":[19,890,3],"unstructured":"unresolved","targets":["state#/fields/auth/field_type/json_schema/properties/credential_type"]},
"group#7d4b17549855bf16fb9a0bf89280c522cbd34ba41cc7d68f4e58f9f5fb14370b":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_5220","chunk_sha256":"2aa7f4cd332c9b6c3710284298fe2a4819b4de25de6bfd0c1d250eddc3543e63","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":980,"context":"identity_access","decisions":{"linkable_pii":[900,2190]},"pii":[60,950]},"rubric":"field-context-v5-semantic-choice","secret":"no","semantic_role":"credential","source_fingerprint":"7d4b17549855bf16fb9a0bf89280c522cbd34ba41cc7d68f4e58f9f5fb14370b","st":[1,1000,3],"unstructured":"no","targets":["state#/fields/auth/field_type/json_schema/properties/refreshable"]},
"group#4542595d1ca34ba432fddeca3f6bc56696ebe256c4c9bae71474e1f0c49a5d7b":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"identity_access","ip":[10,990],"pii":[100,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4542595d1ca34ba432fddeca3f6bc56696ebe256c4c9bae71474e1f0c49a5d7b","st":[3,560,3],"unstructured":"yes","targets":["state#/fields/auth/field_type/json_schema/properties/scopes"]},
"group#af61e704b318c530eb0818eec49f6822eda5a2213953a411bec353755d1e951f":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"identity_access","ip":[10,1000],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"af61e704b318c530eb0818eec49f6822eda5a2213953a411bec353755d1e951f","st":[47,940,3],"unstructured":"yes","targets":["state#/fields/auth/field_type/json_schema/properties/scopes/items"]},
"group#4ef489a6392749c2ce6cf243bd445cd63d0554e87c5e59f2e44f74e47c4b57ed":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"application_component","ip":[50,970],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4ef489a6392749c2ce6cf243bd445cd63d0554e87c5e59f2e44f74e47c4b57ed","st":[65,960,3],"unstructured":"yes","targets":["state#/fields/bridge"]},
"group#4ef76a47367018af54c6710d315886a5c8b89588edd6a4a5edd62a9e62ee91db":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"code_schema","ip":[30,970],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4ef76a47367018af54c6710d315886a5c8b89588edd6a4a5edd62a9e62ee91db","st":[65,990,3],"unstructured":"yes","targets":["state#/fields/bridge/field_type/json_schema"]},
"group#3555e4626a191af4c0ee98bca7b94b13239576d3ad10623d654a277cacaf91c4":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_5110e9346585a29f0d050ece_structured-v3_5","chunk_sha256":"f5475036676c43e0513e903433a9796f37baafe328dcc7982e6d912bac3f6e63","source_sha256":"99350de5e6f86864691ff87091a5ef07c0698abc1f5511e026a83c2a1f56b36e","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/docs/reference/third-party-result-schema-IBM-SCC.md","version_id":"ver_5110e9346585a29f0d050ece"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":410,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"3555e4626a191af4c0ee98bca7b94b13239576d3ad10623d654a277cacaf91c4","st":[68,930,3],"unstructured":"yes","targets":["state#/fields/bridge/field_type/json_schema/properties/checked_at"]},
"group#e2cc8969f7239c81dd71ebb19eade81457f864a7be2c70040f08db333ba8ec85":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"e2cc8969f7239c81dd71ebb19eade81457f864a7be2c70040f08db333ba8ec85","st":[64,570,3],"unstructured":"no","targets":["state#/fields/bridge/field_type/json_schema/properties/http_status"]},
"group#9b582c00135824f00c697367b05aa417721755511c1ec69627310b606485a472":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"application_component","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9b582c00135824f00c697367b05aa417721755511c1ec69627310b606485a472","st":[3,960,3],"unstructured":"yes","targets":["state#/fields/bridge/field_type/json_schema/properties/model_ids"]},
"group#d89b8a86a8b651e85a389f83bc8c816fb6f0af67add5eaa7ee86ef71fc3ed7ff":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"structural_metadata","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d89b8a86a8b651e85a389f83bc8c816fb6f0af67add5eaa7ee86ef71fc3ed7ff","st":[57,840,3],"unstructured":"yes","targets":["state#/fields/bridge/field_type/json_schema/properties/model_ids/items"]},
"group#3de5189bee49014424963f98cd7187dbed511109017d500d69cc888faccedecf":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"code_schema","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3de5189bee49014424963f98cd7187dbed511109017d500d69cc888faccedecf","st":[1,990,3],"unstructured":"no","targets":["state#/fields/bridge/field_type/json_schema/properties/reachable"]},
"group#93b5d88e8c12ba7183d563ef344134dc2a6e53bf3af6852ff8a113ff2a9f78cd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"code_schema","ip":[30,970],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"93b5d88e8c12ba7183d563ef344134dc2a6e53bf3af6852ff8a113ff2a9f78cd","st":[71,960,1],"unstructured":"yes","targets":["state#/fields/bridge/field_type/json_schema/properties/url"]},
"group#3ad9ddf56901f04612b1d935844c07485fe2a7b37ab5cd5834e75f1ae2adf660":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"identity_access","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"3ad9ddf56901f04612b1d935844c07485fe2a7b37ab5cd5834e75f1ae2adf660","st":[47,620,3],"unstructured":"yes","targets":["state#/fields/capability_id"]},
"group#4812cd40a89581eb583eee206a6f41280fc6c326d02b945ff2d25a26cbd01453":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"application_component","ip":[60,950],"pii":[170,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4812cd40a89581eb583eee206a6f41280fc6c326d02b945ff2d25a26cbd01453","st":[65,770,3],"unstructured":"yes","targets":["state#/fields/config"]},
"group#a5e9b769691d373d8d8b7c1754e079ec5e7d68e618043a5d5186d49b0c699bfd":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"application_component","ip":[20,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a5e9b769691d373d8d8b7c1754e079ec5e7d68e618043a5d5186d49b0c699bfd","st":[57,810,3],"unstructured":"yes","targets":["state#/fields/llm_plugin"]},
"group#f89b7e808c12cddd53fa6796740714b45f2a358c17d25da42acceb8a6ee90a25":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"application_component","ip":[20,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f89b7e808c12cddd53fa6796740714b45f2a358c17d25da42acceb8a6ee90a25","st":[57,550,3],"unstructured":"yes","targets":["state#/fields/provider_route"]},
"group#a33036e14ef6233c6bdcea95b8093bf26d209a264ad008eca744f3801d19b8da":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a33036e14ef6233c6bdcea95b8093bf26d209a264ad008eca744f3801d19b8da","st":[57,940,3],"unstructured":"yes","targets":["state#/fields/selected_model"]},
"group#ea996362ae58b879bf79ef9304af7a6ac7abbc14e961d8ec28900f972c15045d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"application_component","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"ea996362ae58b879bf79ef9304af7a6ac7abbc14e961d8ec28900f972c15045d","st":[64,960,1],"unstructured":"yes","targets":["state#/fields/status"]},
"group#3883eb999ca30d243a98e4aebb8dfa8bc3fc318edaad759365ce2c5ff4430726":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"application_component","ip":[40,970],"pii":[250,750]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"3883eb999ca30d243a98e4aebb8dfa8bc3fc318edaad759365ce2c5ff4430726","st":[65,1000,2],"unstructured":"yes","targets":["method_input:configure#/methods/configure/args"]},
"group#ecbdaf67c0b3355b57fbc34044e546039ca5518e28f1145d43aec2f6e81c2ad7":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":280,"context":"code_schema","ip":[30,980],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ecbdaf67c0b3355b57fbc34044e546039ca5518e28f1145d43aec2f6e81c2ad7","st":[65,1000,2],"unstructured":"yes","targets":["method_result:configure#/methods/configure/returns"]},
"group#a61d4bb1ddc1d1b945750104db65b59dd4dc1d3368701f4b772c2c11b8156681":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"application_component","ip":[20,990],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a61d4bb1ddc1d1b945750104db65b59dd4dc1d3368701f4b772c2c11b8156681","st":[71,960,3],"unstructured":"yes","targets":["method_result:configure#/methods/configure/returns/properties/base_url"]},
"group#79c8a64bd8ad1cfdbb5d41cac10473e303b5e5b226cfbf613df164316d20d54a":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"application_component","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"79c8a64bd8ad1cfdbb5d41cac10473e303b5e5b226cfbf613df164316d20d54a","st":[57,370,3],"unstructured":"yes","targets":["method_result:configure#/methods/configure/returns/properties/provider"]},
"group#634af860c7accb8d32ec0444aa99d7f8580c3aa5503a3edd24983ba2e38294b8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"structural_metadata","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"634af860c7accb8d32ec0444aa99d7f8580c3aa5503a3edd24983ba2e38294b8","st":[76,620,3],"unstructured":"no","targets":["method_result:configure#/methods/configure/returns/properties/revision"]},
"group#c999381590c633a4d62f359171e17aca52f6d64b6c5139289ddc6212be213878":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"application_component","ip":[20,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"c999381590c633a4d62f359171e17aca52f6d64b6c5139289ddc6212be213878","st":[57,900,3],"unstructured":"yes","targets":["method_result:configure#/methods/configure/returns/properties/selected_model"]},
"group#b4510ba35ecdad4f0489e51105eceddc1e7284e5903eb49136933b2d1ca05908":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"code_schema","ip":[40,970],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b4510ba35ecdad4f0489e51105eceddc1e7284e5903eb49136933b2d1ca05908","st":[65,1000,2],"unstructured":"yes","targets":["method_input:get_bridge_status#/methods/get_bridge_status/args"]},
"group#8ca5cdceae596b4fd8eb9d12217150123b3f1f344fa92278ce144491204b88c2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"code_schema","ip":[40,960],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8ca5cdceae596b4fd8eb9d12217150123b3f1f344fa92278ce144491204b88c2","st":[65,1000,2],"unstructured":"yes","targets":["method_result:get_bridge_status#/methods/get_bridge_status/returns"]},
"group#35705d40273ebe9ff0dde51a25970e0190c2586c0863bda77f83b262ecd8ba0d":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"code_schema","ip":[30,970],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"35705d40273ebe9ff0dde51a25970e0190c2586c0863bda77f83b262ecd8ba0d","st":[65,970,3],"unstructured":"unresolved","targets":["method_result:get_bridge_status#/methods/get_bridge_status/returns/$defs/NativeBridgeStatus"]},
"group#e76b42dd909b4da48dddac515ec52782993489d416f48b1b2e5b567cc9209bd1":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"structural_metadata","ip":[20,980],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e76b42dd909b4da48dddac515ec52782993489d416f48b1b2e5b567cc9209bd1","st":[57,870,3],"unstructured":"yes","targets":["method_result:get_bridge_status#/methods/get_bridge_status/returns/$defs/NativeBridgeStatus/properties/model_ids/items"]},
"group#9bda0c0443acd9366c7d16208099d32972b09b55f6240129f8235523c4ec7a99":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"infrastructure","ip":[30,970],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9bda0c0443acd9366c7d16208099d32972b09b55f6240129f8235523c4ec7a99","st":[65,700,3],"unstructured":"unresolved","targets":["method_result:get_bridge_status#/methods/get_bridge_status/returns/properties/bridge"]},
"group#4a7b1085c517eebf3991fb6b68a9e7212b9f365e4ab7c35377005480c98cad6a":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"identity_access","ip":[10,990],"pii":[530,480]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4a7b1085c517eebf3991fb6b68a9e7212b9f365e4ab7c35377005480c98cad6a","st":[65,1000,2],"unstructured":"yes","targets":["method_input:refresh_token#/methods/refresh_token/args"]},
"group#740cc8c3b2752423490f1a929b8291f459e353ea27063edb3b8cb5a9430b2111":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"identity_access","ip":[10,990],"pii":[550,430]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"740cc8c3b2752423490f1a929b8291f459e353ea27063edb3b8cb5a9430b2111","st":[65,1000,2],"unstructured":"yes","targets":["method_result:refresh_token#/methods/refresh_token/returns"]},
"group#bcaae190f92e19a4a235ec308310a560edf25f28fdd8957e7a4e38c99750a89a":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"identity_access","ip":[10,1000],"pii":[490,490]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bcaae190f92e19a4a235ec308310a560edf25f28fdd8957e7a4e38c99750a89a","st":[65,990,3],"unstructured":"yes","targets":["method_result:refresh_token#/methods/refresh_token/returns/$defs/TokenRefreshReceipt"]},
"group#26a198b252ade1e457a20de3661ca01a5778839a6140d57e50cd1dd6311aa140":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"identity_access","ip":[0,1000],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"26a198b252ade1e457a20de3661ca01a5778839a6140d57e50cd1dd6311aa140","st":[47,980,3],"unstructured":"yes","targets":["method_result:refresh_token#/methods/refresh_token/returns/$defs/TokenRefreshReceipt/properties/scopes/items"]},
"group#897726f7b9a968842e66d5d582b6e8d14dbbff1d029d3ec441b9a549aaa8e101":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"identity_access","ip":[0,1000],"pii":[480,520]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"897726f7b9a968842e66d5d582b6e8d14dbbff1d029d3ec441b9a549aaa8e101","st":[65,750,3],"unstructured":"yes","targets":["method_result:refresh_token#/methods/refresh_token/returns/properties/token"]}
}"####,
    }
}
// End source-owned Jev field context.
