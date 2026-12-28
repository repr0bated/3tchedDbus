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
    /// Provider protocol selected by the durable runtime owner.
    #[serde(default = "default_provider_route")]
    #[schemars(extend("x-oscal-subid" = "mut.software.antigravity-chat.config-provider@v1"))]
    pub provider: String,
    /// Base URL consumed by native provider requests.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.software.antigravity-chat.config-base-url@v1"))]
    pub base_url: String,
}

/// Bounded native readback from an OpenAI-compatible `/v1/models` endpoint.
#[derive(Debug, Clone, Serialize, Deserialize, Default, schemars::JsonSchema)]
#[schemars(extend("x-opdbus-exact-json-schema" = true))]
pub struct NativeBridgeStatus {
    pub url: String,
    pub reachable: bool,
    pub http_status: u16,
    #[serde(default)]
    pub model_ids: Vec<String>,
    pub checked_at: String,
}

/// Sanitized receipt from the Google credential owner.
#[derive(Debug, Clone, Serialize, Deserialize, Default, schemars::JsonSchema)]
#[schemars(extend("x-opdbus-exact-json-schema" = true))]
pub struct TokenRefreshReceipt {
    pub credential_type: String,
    /// A valid access token was obtained and discarded without disclosure.
    pub token_available: bool,
    /// Time at which the native credential owner completed the observation.
    pub observed_at: String,
    #[serde(default)]
    pub scopes: Vec<String>,
}

/// Runtime options consumed by native Antigravity generation requests.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-opdbus-exact-json-schema" = true))]
pub struct ConfigureInput {
    /// Revision of the shared Antigravity runtime document; zero means absent.
    pub expected_revision: u64,
    /// `gemini` or `openai_compatible`.
    #[schemars(regex(pattern = "^(gemini|openai_compatible)$"))]
    pub provider: String,
    /// HTTPS provider base URL, or a loopback HTTP URL for a local bridge.
    pub base_url: String,
    /// Provider model used when a request does not explicitly select one.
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
        annotations_json: r####"{"version":2,"runs":[{"model":"jev-1.16.0","questions_sha256":"ccbfe5b0f3852cf895b03e49d8f616019e7b471535a6ecde2ba77def254c27a3","date":"2026-12-28"}],"categories":["identifiers_references","enumerations_sets_choice","ai_search_analytics","temporal_date_time","networking_infrastructure_systems","devops_cloud_sre","security_secrets_cryptography","observability_audit_governance","workflow_distributed_systems_orchestration"],"types":["uri","version","enum","model_ref","timestamp","http_status","permission","actor_ref","capability_ref","plugin_ref"],"restricted_reasons":["secret","personal"],"labels":[
{"run":0,"secret":["no",90,"contents"],"personal":["no",70,"contents"],"restricted":"no","targets":["method_input:configure#/methods/configure/args"]},
{"run":0,"category":0,"type":[0,990],"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:configure#/methods/configure/args/properties/base_url"]},
{"run":0,"category":0,"type":[1,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:configure#/methods/configure/args/properties/expected_revision"]},
{"run":0,"category":1,"type":[2,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:configure#/methods/configure/args/properties/provider"]},
{"run":0,"category":2,"type":[3,990],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:configure#/methods/configure/args/properties/selected_model"]},
{"run":0,"secret":["no",40,"model"],"personal":["no",70,"model"],"restricted":"unresolved","targets":["method_input:get_bridge_status#/methods/get_bridge_status/args"]},
{"run":0,"secret":["yes",750,"panel"],"personal":["no",240,"panel"],"restricted":"yes","reasons":[0],"targets":["method_input:refresh_token#/methods/refresh_token/args"]},
{"run":0,"secret":["no",160,"contents"],"personal":["no",80,"contents"],"restricted":"no","targets":["method_result:configure#/methods/configure/returns"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:configure#/methods/configure/returns/properties/base_url"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:configure#/methods/configure/returns/properties/provider"]},
{"run":0,"category":0,"type":[1,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:configure#/methods/configure/returns/properties/revision"]},
{"run":0,"category":2,"type":[3,990],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:configure#/methods/configure/returns/properties/selected_model"]},
{"run":0,"secret":["no",80,"contents"],"personal":["no",70,"contents"],"restricted":"no","targets":["method_result:get_bridge_status#/methods/get_bridge_status/returns"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:get_bridge_status#/methods/get_bridge_status/returns/$defs/NativeBridgeStatus"]},
{"run":0,"category":3,"type":[4,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_bridge_status#/methods/get_bridge_status/returns/$defs/NativeBridgeStatus/properties/checked_at"]},
{"run":0,"category":4,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_bridge_status#/methods/get_bridge_status/returns/$defs/NativeBridgeStatus/properties/http_status"]},
{"run":0,"category":2,"type":[3,990],"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:get_bridge_status#/methods/get_bridge_status/returns/$defs/NativeBridgeStatus/properties/model_ids"]},
{"run":0,"category":2,"type":[3,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_bridge_status#/methods/get_bridge_status/returns/$defs/NativeBridgeStatus/properties/model_ids/items"]},
{"run":0,"category":5,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:get_bridge_status#/methods/get_bridge_status/returns/$defs/NativeBridgeStatus/properties/reachable"]},
{"run":0,"category":0,"type":[0,990],"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_bridge_status#/methods/get_bridge_status/returns/$defs/NativeBridgeStatus/properties/url"]},
{"run":0,"secret":["no",60,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:get_bridge_status#/methods/get_bridge_status/returns/properties/bridge"]},
{"run":0,"secret":["unresolved",840,"contents"],"personal":["unresolved",380,"contents"],"restricted":"unresolved","targets":["method_result:refresh_token#/methods/refresh_token/returns"]},
{"run":0,"secret":["no",110,"contents"],"personal":["no",510,"contents"],"restricted":"no","targets":["method_result:refresh_token#/methods/refresh_token/returns/$defs/TokenRefreshReceipt"]},
{"run":0,"category":1,"type":[2,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:refresh_token#/methods/refresh_token/returns/$defs/TokenRefreshReceipt/properties/credential_type"]},
{"run":0,"category":3,"type":[4,1000],"secret":["no",0,"model"],"personal":["no",90,"model"],"restricted":"no","targets":["method_result:refresh_token#/methods/refresh_token/returns/$defs/TokenRefreshReceipt/properties/observed_at"]},
{"run":0,"category":6,"secret":["no",10,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_result:refresh_token#/methods/refresh_token/returns/$defs/TokenRefreshReceipt/properties/scopes"]},
{"run":0,"category":6,"type":[6,790],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:refresh_token#/methods/refresh_token/returns/$defs/TokenRefreshReceipt/properties/scopes/items"]},
{"run":0,"category":1,"secret":["no",10,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:refresh_token#/methods/refresh_token/returns/$defs/TokenRefreshReceipt/properties/token_available"]},
{"run":0,"secret":["unresolved",950,"contents"],"personal":["unresolved",250,"contents"],"restricted":"unresolved","targets":["method_result:refresh_token#/methods/refresh_token/returns/properties/token"]},
{"run":0,"category":7,"type":[7,990],"secret":["no",10,"panel"],"personal":["yes",760,"tiebreak"],"restricted":"yes","reasons":[1],"targets":["state#/fields/actor_id"]},
{"run":0,"secret":["unresolved",540,"contents"],"personal":["unresolved",440,"contents"],"restricted":"unresolved","targets":["state#/fields/auth"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",250,"contents"],"restricted":"unresolved","targets":["state#/fields/auth/field_type/json_schema"]},
{"run":0,"category":1,"secret":["no",10,"schema"],"personal":["no",50,"schema"],"restricted":"no","targets":["state#/fields/auth/field_type/json_schema/properties/credential_available"]},
{"run":0,"category":1,"type":[2,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/auth/field_type/json_schema/properties/credential_source"]},
{"run":0,"category":1,"type":[2,1000],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/auth/field_type/json_schema/properties/credential_type"]},
{"run":0,"category":1,"secret":["no",10,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["state#/fields/auth/field_type/json_schema/properties/refreshable"]},
{"run":0,"category":6,"secret":["no",10,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["state#/fields/auth/field_type/json_schema/properties/scopes"]},
{"run":0,"category":6,"type":[6,800],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/auth/field_type/json_schema/properties/scopes/items"]},
{"run":0,"secret":["no",130,"contents"],"personal":["no",50,"contents"],"restricted":"no","targets":["state#/fields/bridge"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["state#/fields/bridge/field_type/json_schema"]},
{"run":0,"category":3,"type":[4,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/bridge/field_type/json_schema/properties/checked_at"]},
{"run":0,"category":4,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/bridge/field_type/json_schema/properties/http_status"]},
{"run":0,"category":2,"type":[3,980],"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["state#/fields/bridge/field_type/json_schema/properties/model_ids"]},
{"run":0,"category":2,"type":[3,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/bridge/field_type/json_schema/properties/model_ids/items"]},
{"run":0,"category":1,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["state#/fields/bridge/field_type/json_schema/properties/reachable"]},
{"run":0,"category":0,"type":[0,990],"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/bridge/field_type/json_schema/properties/url"]},
{"run":0,"category":8,"type":[8,1000],"secret":["no",140,"panel"],"personal":["no",10,"panel"],"restricted":"no","targets":["state#/fields/capability_id"]},
{"run":0,"secret":["no",100,"contents"],"personal":["no",60,"contents"],"restricted":"no","targets":["state#/fields/config"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/base_url"]},
{"run":0,"category":1,"type":[2,980],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/config/field_type/object/provider"]},
{"run":0,"category":0,"type":[9,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/llm_plugin"]},
{"run":0,"category":1,"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/provider_route"]},
{"run":0,"category":2,"type":[3,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/selected_model"]},
{"run":0,"category":1,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/status"]}
]}"####,
    }
}
// End source-owned Jev field context.
