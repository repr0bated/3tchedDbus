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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"application_component","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"4ab36be17958fd06a8b42e313d5a6b534ce64e85ca28db6f7797430e034a9c99","st":[19,870,3],"unstructured":"yes","semantic_type_hint":"enum_discriminator"} */ /// Provider protocol selected by the durable runtime owner.
    #[serde(default = "default_provider_route")]
    #[schemars(extend("x-oscal-subid" = "mut.software.antigravity-chat.config-provider@v1"))]
    pub provider: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"application_component","ip":[20,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"3d3c1a67c0a07fe633e60d4594a61964d4f51dac2d76c44fc24d91f5978f8658","st":[71,1000,3],"unstructured":"yes","semantic_type_hint":"uri"} */ /// Base URL consumed by native provider requests.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.antigravity-chat.config-base-url@v1"))]
    pub base_url: String,
}

/// Bounded native readback from an OpenAI-compatible `/v1/models` endpoint.
#[derive(Debug, Clone, Serialize, Deserialize, Default, schemars::JsonSchema)]
#[schemars(extend("x-opdbus-exact-json-schema" = true))]
pub struct NativeBridgeStatus {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"infrastructure","ip":[20,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cd61eee7464eee6dc0b6a8fa8a9081a584e6c62a1f994414b11efa56a4acc608","st":[71,960,1],"unstructured":"yes","semantic_type_hint":"uri"} */ pub url: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"7cb3021b2695fade189ec6947baf536bdc417c5f1277bc5974f1fa24b1392f54","st":[1,980,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ pub reachable: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5bc7ccb2cec716805c5a3cbe85d371aca98d497d579abae300b996798f21d522","st":[30,500,3],"unstructured":"no","semantic_type_hint":"unknown"} */ pub http_status: u16,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"application_component","ip":[20,980],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a23c0c208db02d163407d8aac711e5e24152870ad5d8558ed2ea4eea69a7b41b","st":[3,880,3],"unstructured":"yes","semantic_type_hint":"collection"} */ #[serde(default)]
    pub model_ids: Vec<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"infrastructure","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"ec193f7bef34bd1c7939eb34aaf4912466c01dbf4ec5ab0fa9fc2b2532f85c9b","st":[68,950,3],"unstructured":"yes","semantic_type_hint":"timestamp"} */ pub checked_at: String,
}

/// Sanitized receipt from the Google credential owner.
#[derive(Debug, Clone, Serialize, Deserialize, Default, schemars::JsonSchema)]
#[schemars(extend("x-opdbus-exact-json-schema" = true))]
pub struct TokenRefreshReceipt {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_35f5eb891275eba8d69849ee_structured-v2_2392","chunk_sha256":"1b021b65ed472d9a0083f7762aa48bd4d5fa1280cb0d2fc4264f54ba9681c1f5","source_sha256":"9ada1f640b91072b96ffed1fd469cbef62fab4a4b53817088c603c2a7111f6ff","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_35f5eb891275eba8d69849ee"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"credential","source_fingerprint":"b274ea4d8bcd5e29859e840a80e2b54ba6f2ceac5237166aba3c0f84eb6ef267","st":[19,860,3],"unstructured":"yes","semantic_type_hint":"enum_discriminator"} */ pub credential_type: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_5220","chunk_sha256":"2aa7f4cd332c9b6c3710284298fe2a4819b4de25de6bfd0c1d250eddc3543e63","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":990,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"12032dc727a135946f6bd29ebe689215ae6fb4d12d279828b5d3db19d256398d","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// A valid access token was obtained and discarded without disclosure.
    pub token_available: bool,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_e823fd303d024a79cf4c1bfb_structured-v3_347","chunk_sha256":"d39e4794cbddadd0f13b367fb17f10785285bebca8125ae07a88a2b67d4e62b5","source_sha256":"fd68bad4c1fee98dd1b2511884b585fb1f14265d4c5693d0492a25dd66e73dde","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-171/rev3/json/NIST_SP800-171_rev3_catalog.json","version_id":"ver_e823fd303d024a79cf4c1bfb"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":870,"context":"identity_access","pii":[480,520]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"5edcce0118a3abbfe9bb388c4de59131efcc305bb9548550dbb95aa5f9ad25b5","st":[68,960,3],"unstructured":"yes","semantic_type_hint":"timestamp"} */ /// Time at which the native credential owner completed the observation.
    pub observed_at: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"identity_access","ip":[10,990],"pii":[150,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"66ec425396f2513f0f5ba7317de0907b7615f1c81536fe893884759911d3fa12","st":[3,680,3],"unstructured":"yes","semantic_type_hint":"collection"} */ #[serde(default)]
    pub scopes: Vec<String>,
}

/// Runtime options consumed by native Antigravity generation requests.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-opdbus-exact-json-schema" = true))]
pub struct ConfigureInput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"application_component","ip":[20,980],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"6ddbcff8783708c8b37bc2dc4791bc3edf3a77abeba50272e1594689fc3f7444","st":[76,960,3],"unstructured":"no","semantic_type_hint":"version"} */ /// Revision of the shared Antigravity runtime document; zero means absent.
    pub expected_revision: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"application_component","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f249b6a9f118352090b480ae042dae37a573acfab25ec2707d07200da881043a","st":[19,980,3],"unstructured":"unresolved","semantic_type_hint":"enum_discriminator"} */ /// `gemini` or `openai_compatible`.
    #[schemars(regex(pattern = "^(gemini|openai_compatible)$"))]
    pub provider: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"application_component","ip":[30,980],"pii":[200,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"0d97f23aa13312a2829e003e44b0bbc0809de8bf56949a75a6c14b3d8fde0339","st":[71,1000,3],"unstructured":"yes","semantic_type_hint":"uri"} */ /// HTTPS provider base URL, or a loopback HTTP URL for a local bridge.
    pub base_url: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"application_component","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"afce7c9d1ce0b8428c45c6ad9388390c18f5a968ff295ece020cb4b6348c439f","st":[57,850,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Provider model used when a request does not explicitly select one.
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
"group#4ab36be17958fd06a8b42e313d5a6b534ce64e85ca28db6f7797430e034a9c99":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"application_component","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"4ab36be17958fd06a8b42e313d5a6b534ce64e85ca28db6f7797430e034a9c99","st":[19,870,3],"unstructured":"yes","targets":["state#/fields/config/field_type/object/provider"]},
"group#3d3c1a67c0a07fe633e60d4594a61964d4f51dac2d76c44fc24d91f5978f8658":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"application_component","ip":[20,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"3d3c1a67c0a07fe633e60d4594a61964d4f51dac2d76c44fc24d91f5978f8658","st":[71,1000,3],"unstructured":"yes","targets":["state#/fields/config/field_type/object/base_url"]},
"group#cd61eee7464eee6dc0b6a8fa8a9081a584e6c62a1f994414b11efa56a4acc608":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"infrastructure","ip":[20,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cd61eee7464eee6dc0b6a8fa8a9081a584e6c62a1f994414b11efa56a4acc608","st":[71,960,1],"unstructured":"yes","targets":["method_result:get_bridge_status#/methods/get_bridge_status/returns/$defs/NativeBridgeStatus/properties/url"]},
"group#7cb3021b2695fade189ec6947baf536bdc417c5f1277bc5974f1fa24b1392f54":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"7cb3021b2695fade189ec6947baf536bdc417c5f1277bc5974f1fa24b1392f54","st":[1,980,3],"unstructured":"no","targets":["method_result:get_bridge_status#/methods/get_bridge_status/returns/$defs/NativeBridgeStatus/properties/reachable"]},
"group#5bc7ccb2cec716805c5a3cbe85d371aca98d497d579abae300b996798f21d522":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5bc7ccb2cec716805c5a3cbe85d371aca98d497d579abae300b996798f21d522","st":[30,500,3],"unstructured":"no","targets":["method_result:get_bridge_status#/methods/get_bridge_status/returns/$defs/NativeBridgeStatus/properties/http_status"]},
"group#a23c0c208db02d163407d8aac711e5e24152870ad5d8558ed2ea4eea69a7b41b":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"application_component","ip":[20,980],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a23c0c208db02d163407d8aac711e5e24152870ad5d8558ed2ea4eea69a7b41b","st":[3,880,3],"unstructured":"yes","targets":["method_result:get_bridge_status#/methods/get_bridge_status/returns/$defs/NativeBridgeStatus/properties/model_ids"]},
"group#ec193f7bef34bd1c7939eb34aaf4912466c01dbf4ec5ab0fa9fc2b2532f85c9b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"infrastructure","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"ec193f7bef34bd1c7939eb34aaf4912466c01dbf4ec5ab0fa9fc2b2532f85c9b","st":[68,950,3],"unstructured":"yes","targets":["method_result:get_bridge_status#/methods/get_bridge_status/returns/$defs/NativeBridgeStatus/properties/checked_at"]},
"group#b274ea4d8bcd5e29859e840a80e2b54ba6f2ceac5237166aba3c0f84eb6ef267":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_35f5eb891275eba8d69849ee_structured-v2_2392","chunk_sha256":"1b021b65ed472d9a0083f7762aa48bd4d5fa1280cb0d2fc4264f54ba9681c1f5","source_sha256":"9ada1f640b91072b96ffed1fd469cbef62fab4a4b53817088c603c2a7111f6ff","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_35f5eb891275eba8d69849ee"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"credential","source_fingerprint":"b274ea4d8bcd5e29859e840a80e2b54ba6f2ceac5237166aba3c0f84eb6ef267","st":[19,860,3],"unstructured":"yes","targets":["method_result:refresh_token#/methods/refresh_token/returns/$defs/TokenRefreshReceipt/properties/credential_type"]},
"group#12032dc727a135946f6bd29ebe689215ae6fb4d12d279828b5d3db19d256398d":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_5220","chunk_sha256":"2aa7f4cd332c9b6c3710284298fe2a4819b4de25de6bfd0c1d250eddc3543e63","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":990,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"12032dc727a135946f6bd29ebe689215ae6fb4d12d279828b5d3db19d256398d","st":[1,1000,3],"unstructured":"no","targets":["method_result:refresh_token#/methods/refresh_token/returns/$defs/TokenRefreshReceipt/properties/token_available"]},
"group#5edcce0118a3abbfe9bb388c4de59131efcc305bb9548550dbb95aa5f9ad25b5":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_e823fd303d024a79cf4c1bfb_structured-v3_347","chunk_sha256":"d39e4794cbddadd0f13b367fb17f10785285bebca8125ae07a88a2b67d4e62b5","source_sha256":"fd68bad4c1fee98dd1b2511884b585fb1f14265d4c5693d0492a25dd66e73dde","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-171/rev3/json/NIST_SP800-171_rev3_catalog.json","version_id":"ver_e823fd303d024a79cf4c1bfb"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":870,"context":"identity_access","pii":[480,520]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"5edcce0118a3abbfe9bb388c4de59131efcc305bb9548550dbb95aa5f9ad25b5","st":[68,960,3],"unstructured":"yes","targets":["method_result:refresh_token#/methods/refresh_token/returns/$defs/TokenRefreshReceipt/properties/observed_at"]},
"group#66ec425396f2513f0f5ba7317de0907b7615f1c81536fe893884759911d3fa12":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"identity_access","ip":[10,990],"pii":[150,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"66ec425396f2513f0f5ba7317de0907b7615f1c81536fe893884759911d3fa12","st":[3,680,3],"unstructured":"yes","targets":["method_result:refresh_token#/methods/refresh_token/returns/$defs/TokenRefreshReceipt/properties/scopes"]},
"group#6ddbcff8783708c8b37bc2dc4791bc3edf3a77abeba50272e1594689fc3f7444":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"application_component","ip":[20,980],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"6ddbcff8783708c8b37bc2dc4791bc3edf3a77abeba50272e1594689fc3f7444","st":[76,960,3],"unstructured":"no","targets":["method_input:configure#/methods/configure/args/properties/expected_revision"]},
"group#f249b6a9f118352090b480ae042dae37a573acfab25ec2707d07200da881043a":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"application_component","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f249b6a9f118352090b480ae042dae37a573acfab25ec2707d07200da881043a","st":[19,980,3],"unstructured":"unresolved","targets":["method_input:configure#/methods/configure/args/properties/provider"]},
"group#0d97f23aa13312a2829e003e44b0bbc0809de8bf56949a75a6c14b3d8fde0339":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"application_component","ip":[30,980],"pii":[200,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"0d97f23aa13312a2829e003e44b0bbc0809de8bf56949a75a6c14b3d8fde0339","st":[71,1000,3],"unstructured":"yes","targets":["method_input:configure#/methods/configure/args/properties/base_url"]},
"group#afce7c9d1ce0b8428c45c6ad9388390c18f5a968ff295ece020cb4b6348c439f":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"application_component","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"afce7c9d1ce0b8428c45c6ad9388390c18f5a968ff295ece020cb4b6348c439f","st":[57,850,3],"unstructured":"yes","targets":["method_input:configure#/methods/configure/args/properties/selected_model"]},
"group#7ecd4118e0796f4c81efec72637420b863caa63ca101bfeed1c8d853bbf5cfeb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_4745","chunk_sha256":"3628c2ffc33f46ecf832c05a973c950f0a18c6729bd6e978fdc40eef73647caf","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":610,"context":"compliance_audit","pii":[1210,550]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"7ecd4118e0796f4c81efec72637420b863caa63ca101bfeed1c8d853bbf5cfeb","st":[72,640,3],"unstructured":"yes","targets":["state#/fields/actor_id"]},
"group#e1aa46d25e5fdeaead01ef8609f1e87da0239a4c065e24e141508bdeb11203c4":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"identity_access","ip":[10,990],"pii":[240,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e1aa46d25e5fdeaead01ef8609f1e87da0239a4c065e24e141508bdeb11203c4","st":[65,910,3],"unstructured":"yes","targets":["state#/fields/auth"]},
"group#10761e865ae00e0992af6a9e7ac2a3ab5f35d1ed44c12137149a8b04e92458ef":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"identity_access","ip":[10,990],"pii":[120,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"10761e865ae00e0992af6a9e7ac2a3ab5f35d1ed44c12137149a8b04e92458ef","st":[65,950,3],"unstructured":"yes","targets":["state#/fields/auth/field_type/json_schema"]},
"group#e09bfb88b11ad059bb2e0b248ac5f84f36919354dba8de13718bc5e288683049":{"direct_pii":"no","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"identity_access","decisions":{"direct_pii":[940,2310],"linkable_pii":[940,2310],"secret":[970,2350]},"ip":[0,1000],"pii":[50,960]},"rubric":"field-context-v5-semantic-choice","secret":"no","semantic_role":"credential","source_fingerprint":"e09bfb88b11ad059bb2e0b248ac5f84f36919354dba8de13718bc5e288683049","st":[1,1000,3],"unstructured":"no","targets":["state#/fields/auth/field_type/json_schema/properties/credential_available"]},
"group#cc4414510d6084900bc452743ec7f61674c4f01ef11a210442b267cef336b4c0":{"direct_pii":"no","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"identity_access","decisions":{"direct_pii":[950,2040],"linkable_pii":[950,2040],"secret":[960,2450]},"ip":[10,1000],"pii":[70,940]},"rubric":"field-context-v5-semantic-choice","secret":"no","semantic_role":"unresolved","source_fingerprint":"cc4414510d6084900bc452743ec7f61674c4f01ef11a210442b267cef336b4c0","st":[19,590,3],"unstructured":"yes","targets":["state#/fields/auth/field_type/json_schema/properties/credential_source"]},
"group#e1ffdd5d7c8fed6f29066fc13c0a0d310e2b2f07ae6c8aec46e974deb4a675ac":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"identity_access","decisions":{"secret":[920,2120]},"ip":[0,1000],"pii":[50,960]},"rubric":"field-context-v5-semantic-choice","secret":"no","semantic_role":"credential","source_fingerprint":"e1ffdd5d7c8fed6f29066fc13c0a0d310e2b2f07ae6c8aec46e974deb4a675ac","st":[19,890,3],"unstructured":"unresolved","targets":["state#/fields/auth/field_type/json_schema/properties/credential_type"]},
"group#3e94e44ed45f698e5d7f2da590709b4da816c99104e359d25bada6b9feb6caff":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_5220","chunk_sha256":"2aa7f4cd332c9b6c3710284298fe2a4819b4de25de6bfd0c1d250eddc3543e63","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":980,"context":"identity_access","decisions":{"linkable_pii":[900,2190]},"pii":[60,950]},"rubric":"field-context-v5-semantic-choice","secret":"no","semantic_role":"credential","source_fingerprint":"3e94e44ed45f698e5d7f2da590709b4da816c99104e359d25bada6b9feb6caff","st":[1,1000,3],"unstructured":"no","targets":["state#/fields/auth/field_type/json_schema/properties/refreshable"]},
"group#3ae94c530d7e6d0131f8a25295c1f7cfe58c6d2d2fd01e9d320aee844f50cd5f":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"identity_access","ip":[10,990],"pii":[100,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3ae94c530d7e6d0131f8a25295c1f7cfe58c6d2d2fd01e9d320aee844f50cd5f","st":[3,560,3],"unstructured":"yes","targets":["state#/fields/auth/field_type/json_schema/properties/scopes"]},
"group#50dcabbad70d7717856b6cc0784bcb7e22ea38602ba7a2f267bab917d397a3a5":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"identity_access","ip":[10,1000],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"50dcabbad70d7717856b6cc0784bcb7e22ea38602ba7a2f267bab917d397a3a5","st":[47,940,3],"unstructured":"yes","targets":["state#/fields/auth/field_type/json_schema/properties/scopes/items"]},
"group#2b664e2d73dff9fbdd427c811e97fbc77f42713b8f777f508710a10241a0fd80":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"application_component","ip":[50,970],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2b664e2d73dff9fbdd427c811e97fbc77f42713b8f777f508710a10241a0fd80","st":[65,960,3],"unstructured":"yes","targets":["state#/fields/bridge"]},
"group#9eafa42b46a54ecdb520c174c85c6285cf1efeb3097eccc553c3dad3c0904dbe":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"code_schema","ip":[30,970],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9eafa42b46a54ecdb520c174c85c6285cf1efeb3097eccc553c3dad3c0904dbe","st":[65,990,3],"unstructured":"yes","targets":["state#/fields/bridge/field_type/json_schema"]},
"group#ac6e82bc20e00e65248664dab5c9fa72fe712c03011191f55128dc0687746994":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_5110e9346585a29f0d050ece_structured-v3_5","chunk_sha256":"f5475036676c43e0513e903433a9796f37baafe328dcc7982e6d912bac3f6e63","source_sha256":"99350de5e6f86864691ff87091a5ef07c0698abc1f5511e026a83c2a1f56b36e","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/docs/reference/third-party-result-schema-IBM-SCC.md","version_id":"ver_5110e9346585a29f0d050ece"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":410,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"ac6e82bc20e00e65248664dab5c9fa72fe712c03011191f55128dc0687746994","st":[68,930,3],"unstructured":"yes","targets":["state#/fields/bridge/field_type/json_schema/properties/checked_at"]},
"group#03ff2cafccc3ca1e9ed9b7f8c87b1cec734d3a424e0194a835fc85fbc09c9280":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"03ff2cafccc3ca1e9ed9b7f8c87b1cec734d3a424e0194a835fc85fbc09c9280","st":[64,570,3],"unstructured":"no","targets":["state#/fields/bridge/field_type/json_schema/properties/http_status"]},
"group#a6009b1ecadf3bb2bf77a2545e67367e3514006534449bc577a59fd90a361d9b":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"application_component","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a6009b1ecadf3bb2bf77a2545e67367e3514006534449bc577a59fd90a361d9b","st":[3,960,3],"unstructured":"yes","targets":["state#/fields/bridge/field_type/json_schema/properties/model_ids"]},
"group#2818f012ce9e6962f3a33831e738f2d6c2daf72b4af5f6227040979a5f5c8c99":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"structural_metadata","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2818f012ce9e6962f3a33831e738f2d6c2daf72b4af5f6227040979a5f5c8c99","st":[57,840,3],"unstructured":"yes","targets":["state#/fields/bridge/field_type/json_schema/properties/model_ids/items"]},
"group#e186b6064c91e1335fdb8d865199087e5127681a22b706aa0436acbe68e9fa56":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"code_schema","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e186b6064c91e1335fdb8d865199087e5127681a22b706aa0436acbe68e9fa56","st":[1,990,3],"unstructured":"no","targets":["state#/fields/bridge/field_type/json_schema/properties/reachable"]},
"group#a297a37ed6d6e3a1609e44b37d00a9632664974ebbea9fdb09604b5c7d4ce204":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"code_schema","ip":[30,970],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"a297a37ed6d6e3a1609e44b37d00a9632664974ebbea9fdb09604b5c7d4ce204","st":[71,960,1],"unstructured":"yes","targets":["state#/fields/bridge/field_type/json_schema/properties/url"]},
"group#6eb9f10e86a8deabc622e030b3817969c50fa6dc031343e0c6b8a36b64f85faf":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"identity_access","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"6eb9f10e86a8deabc622e030b3817969c50fa6dc031343e0c6b8a36b64f85faf","st":[47,620,3],"unstructured":"yes","targets":["state#/fields/capability_id"]},
"group#e60f0a990158da191e485751fd78b89a537813ab01ccea3b4dfe290f4ba47299":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"application_component","ip":[60,950],"pii":[170,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e60f0a990158da191e485751fd78b89a537813ab01ccea3b4dfe290f4ba47299","st":[65,770,3],"unstructured":"yes","targets":["state#/fields/config"]},
"group#e3a6ff3a3f8b769e04423388f7ec169150fc6e438211877e8060e6baf8d21800":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"application_component","ip":[20,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"e3a6ff3a3f8b769e04423388f7ec169150fc6e438211877e8060e6baf8d21800","st":[57,810,3],"unstructured":"yes","targets":["state#/fields/llm_plugin"]},
"group#1bc20c6479eb70fa88c4dda2ce8839d6af4623303d06e463eb04e0c3feaaf9f2":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"application_component","ip":[20,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"1bc20c6479eb70fa88c4dda2ce8839d6af4623303d06e463eb04e0c3feaaf9f2","st":[57,550,3],"unstructured":"yes","targets":["state#/fields/provider_route"]},
"group#4f098fce8b936553ea212a03f2b459dfa11e1e01b0bdd1dae2ba77ab59fa80a1":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"4f098fce8b936553ea212a03f2b459dfa11e1e01b0bdd1dae2ba77ab59fa80a1","st":[57,940,3],"unstructured":"yes","targets":["state#/fields/selected_model"]},
"group#c48850ee7798747ebbb1765e308d10e2c6b0b9317a9e88bc063c1941913fa29e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"application_component","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"c48850ee7798747ebbb1765e308d10e2c6b0b9317a9e88bc063c1941913fa29e","st":[64,960,1],"unstructured":"yes","targets":["state#/fields/status"]},
"group#8ab1306092a54d55d2f0012ca450619ce267548a76e63165249f7735e021ed0e":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"application_component","ip":[40,970],"pii":[250,750]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"8ab1306092a54d55d2f0012ca450619ce267548a76e63165249f7735e021ed0e","st":[65,1000,2],"unstructured":"yes","targets":["method_input:configure#/methods/configure/args"]},
"group#e2fa2fcb2f2d71572853de28283d27b5fee0ed3f99f16312667151d121b5a979":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":280,"context":"code_schema","ip":[30,980],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e2fa2fcb2f2d71572853de28283d27b5fee0ed3f99f16312667151d121b5a979","st":[65,1000,2],"unstructured":"yes","targets":["method_result:configure#/methods/configure/returns"]},
"group#a9db57be180df0cd29dc142818519c0d90ceb96f5ffa988d64f33fa61cf69a43":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"application_component","ip":[20,990],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a9db57be180df0cd29dc142818519c0d90ceb96f5ffa988d64f33fa61cf69a43","st":[71,960,3],"unstructured":"yes","targets":["method_result:configure#/methods/configure/returns/properties/base_url"]},
"group#9f7e7db3c7cc46d437d3ba5779f7db486d1c4dc05f8af4bf9d4c837b94e3dcd4":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"application_component","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9f7e7db3c7cc46d437d3ba5779f7db486d1c4dc05f8af4bf9d4c837b94e3dcd4","st":[57,370,3],"unstructured":"yes","targets":["method_result:configure#/methods/configure/returns/properties/provider"]},
"group#f35866d955397cbf7151845695598eb7790d9199a21fb208f9749df7f7e402ff":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"structural_metadata","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f35866d955397cbf7151845695598eb7790d9199a21fb208f9749df7f7e402ff","st":[76,620,3],"unstructured":"no","targets":["method_result:configure#/methods/configure/returns/properties/revision"]},
"group#5ca6c611bcf605f6f7783a90881e25f00d81da734e33a59b7bbd1e90105f9372":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"application_component","ip":[20,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"5ca6c611bcf605f6f7783a90881e25f00d81da734e33a59b7bbd1e90105f9372","st":[57,900,3],"unstructured":"yes","targets":["method_result:configure#/methods/configure/returns/properties/selected_model"]},
"group#e8baa5a583cc81a8f90e4537a7732fc701e132e8667dd01c14fda4d986b33011":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"code_schema","ip":[40,970],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e8baa5a583cc81a8f90e4537a7732fc701e132e8667dd01c14fda4d986b33011","st":[65,1000,2],"unstructured":"yes","targets":["method_input:get_bridge_status#/methods/get_bridge_status/args"]},
"group#650dea18d1053378aa33842a8285fa822ea56bac07fefab1fa8a473a6c564c0a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"code_schema","ip":[40,960],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"650dea18d1053378aa33842a8285fa822ea56bac07fefab1fa8a473a6c564c0a","st":[65,1000,2],"unstructured":"yes","targets":["method_result:get_bridge_status#/methods/get_bridge_status/returns"]},
"group#d5e30588b522bfe2a1752220005914ee87733112524e567779bd2769f4ef4236":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"code_schema","ip":[30,970],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"d5e30588b522bfe2a1752220005914ee87733112524e567779bd2769f4ef4236","st":[65,970,3],"unstructured":"unresolved","targets":["method_result:get_bridge_status#/methods/get_bridge_status/returns/$defs/NativeBridgeStatus"]},
"group#05331470fa51ce1ecdd56d07acc390697ce56bb8fae29bd1c69e1cf924b047bc":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"structural_metadata","ip":[20,980],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"05331470fa51ce1ecdd56d07acc390697ce56bb8fae29bd1c69e1cf924b047bc","st":[57,870,3],"unstructured":"yes","targets":["method_result:get_bridge_status#/methods/get_bridge_status/returns/$defs/NativeBridgeStatus/properties/model_ids/items"]},
"group#15b0877a124164e3fdb129ca5d89eb735bd12362e842d280dbcd7247a2d6db2f":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"infrastructure","ip":[30,970],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"15b0877a124164e3fdb129ca5d89eb735bd12362e842d280dbcd7247a2d6db2f","st":[65,700,3],"unstructured":"unresolved","targets":["method_result:get_bridge_status#/methods/get_bridge_status/returns/properties/bridge"]},
"group#44681b9742d3803c0a88e63bca1d6dc4259e187140f99832bed73f436b4539dc":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"identity_access","ip":[10,990],"pii":[530,480]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"44681b9742d3803c0a88e63bca1d6dc4259e187140f99832bed73f436b4539dc","st":[65,1000,2],"unstructured":"yes","targets":["method_input:refresh_token#/methods/refresh_token/args"]},
"group#65659cfcfc4198f7cdd53a185a20ff39096e714d7d510d22cb301ce67505ef29":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"identity_access","ip":[10,990],"pii":[550,430]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"65659cfcfc4198f7cdd53a185a20ff39096e714d7d510d22cb301ce67505ef29","st":[65,1000,2],"unstructured":"yes","targets":["method_result:refresh_token#/methods/refresh_token/returns"]},
"group#f174601c967d61994b5b4bf9d10c3904ff39e2d82a0f07464c3e3f3860c1174b":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"identity_access","ip":[10,1000],"pii":[490,490]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f174601c967d61994b5b4bf9d10c3904ff39e2d82a0f07464c3e3f3860c1174b","st":[65,990,3],"unstructured":"yes","targets":["method_result:refresh_token#/methods/refresh_token/returns/$defs/TokenRefreshReceipt"]},
"group#48a5e7e09030aa5597ffecb9026a238f8db299776d7fa4588ce8bf798f675bde":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"identity_access","ip":[0,1000],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"48a5e7e09030aa5597ffecb9026a238f8db299776d7fa4588ce8bf798f675bde","st":[47,980,3],"unstructured":"yes","targets":["method_result:refresh_token#/methods/refresh_token/returns/$defs/TokenRefreshReceipt/properties/scopes/items"]},
"group#af0ffd28194792f3e660a634a1e88e4619838cf8669fd614aa2f16776c45477f":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"identity_access","ip":[0,1000],"pii":[480,520]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"af0ffd28194792f3e660a634a1e88e4619838cf8669fd614aa2f16776c45477f","st":[65,750,3],"unstructured":"yes","targets":["method_result:refresh_token#/methods/refresh_token/returns/properties/token"]}
}"####,
    }
}
// End source-owned Jev field context.
