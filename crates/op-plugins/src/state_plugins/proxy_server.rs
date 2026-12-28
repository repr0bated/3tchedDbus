use super::plugin_scaffold_helpers::method_decl_from_schemars_with_output;
use anyhow::Result;
use async_trait::async_trait;
use op_state::{ApplyResult, Checkpoint, PluginCapabilities, StateDiff, StatePlugin};
use op_state_store::{PluginSchema, SideEffect};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use simd_json::OwnedValue as Value;

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.network.proxy-server.schema@v1"))]
#[schemars(extend("x-oscal-category" = "network"))]
pub struct ProxyServerState {
    pub revision: u64,
    #[schemars(extend("x-opdbus-exact-json-schema" = true))]
    pub proxies: std::collections::BTreeMap<String, ProxyStatus>,
}

/// A named, fixed-destination TCP relay. This is not a forward HTTP proxy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProxyConfig {
    pub enabled: bool,
    /// Literal local IP address; host names are not accepted for binding.
    pub bind_address: String,
    #[schemars(range(min = 1, max = 65535))]
    pub port: u16,
    /// Fixed literal IP:port destination (IPv6 uses brackets).
    pub upstream: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProxyStatus {
    pub config: ProxyConfig,
    pub running: bool,
    pub bound_address: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProxyMethodOutput {
    pub name: String,
    pub revision: u64,
    pub status: ProxyStatus,
}

/// StartProxy method input
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct StartProxyInput {
    /// Proxy server identifier
    pub name: String,
    /// Port to bind to
    pub port: Option<u16>,
    pub expected_revision: u64,
}

/// StopProxy method input
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct StopProxyInput {
    /// Proxy server identifier
    pub name: String,
    pub expected_revision: u64,
}

/// ConfigureProxy method input
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ConfigureProxyInput {
    /// Proxy server identifier
    pub name: String,
    /// Enable/disable the proxy
    pub enabled: Option<bool>,
    pub bind_address: Option<String>,
    /// Port number
    pub port: Option<u16>,
    /// Fixed literal upstream IP:port; no URL credentials or request-time destination.
    pub upstream: Option<String>,
    pub expected_revision: u64,
}

pub struct ProxyServerPlugin;

impl Default for ProxyServerPlugin {
    fn default() -> Self {
        Self
    }
}

impl ProxyServerPlugin {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl StatePlugin for ProxyServerPlugin {
    fn name(&self) -> &str {
        "proxy_server"
    }

    fn version(&self) -> &str {
        "2.0.0"
    }

    fn schema(&self) -> Option<op_state_store::PluginSchema> {
        Some(proxy_server_schema().subsidiary(|_| false))
    }

    async fn calculate_diff(&self, _current: &Value, _desired: &Value) -> Result<StateDiff> {
        anyhow::bail!("proxy_server reconciliation has no authoritative backend")
    }

    async fn apply_state(&self, _diff: &StateDiff) -> Result<ApplyResult> {
        anyhow::bail!("proxy_server apply has no authoritative backend")
    }

    async fn verify_state(&self, _desired: &Value) -> Result<bool> {
        anyhow::bail!("proxy_server verification requires authoritative readback")
    }

    async fn create_checkpoint(&self) -> Result<Checkpoint> {
        anyhow::bail!("proxy_server has no authoritative checkpoint owner")
    }

    async fn rollback(&self, _checkpoint: &Checkpoint) -> Result<()> {
        anyhow::bail!("proxy_server has no authoritative rollback owner")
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

pub(crate) fn proxy_server_schema() -> PluginSchema {
    let root = serde_json::to_value(schemars::schema_for!(ProxyServerState))
        .expect("schemars schema serializes to JSON");
    let mut schema = super::schemars_adapter::plugin_schema_from_json(
        "proxy_server",
        "2.0.0",
        "Named fixed-destination TCP relays; configure durable intent, explicitly start or stop listeners",
        &root,
    );

    // The owning relay implements these contracts; no external proxy spec is implied.
    schema.methods.insert(
        "start_proxy".to_string(),
        method_decl_from_schemars_with_output::<StartProxyInput, ProxyMethodOutput>(
            "start_proxy",
            SideEffect::Mutation,
            false,
            "cap.network.proxy.start@v1",
            "mut.network.proxy.start@v1",
        ),
    );
    schema.methods.insert(
        "stop_proxy".to_string(),
        method_decl_from_schemars_with_output::<StopProxyInput, ProxyMethodOutput>(
            "stop_proxy",
            SideEffect::Mutation,
            false,
            "cap.network.proxy.stop@v1",
            "mut.network.proxy.stop@v1",
        ),
    );
    schema.methods.insert(
        "configure".to_string(),
        method_decl_from_schemars_with_output::<ConfigureProxyInput, ProxyMethodOutput>(
            "configure",
            SideEffect::Mutation,
            false,
            "cap.network.proxy.configure@v1",
            "mut.network.proxy.configure@v1",
        ),
    );

    schema.capabilities.insert(
        "cap.network.proxy.start@v1".to_string(),
        op_state_store::CapabilityDecl {
            id: "cap.network.proxy.start@v1".to_string(),
            description: "Grants: start_proxy.".to_string(),
        },
    );
    schema.capabilities.insert(
        "cap.network.proxy.stop@v1".to_string(),
        op_state_store::CapabilityDecl {
            id: "cap.network.proxy.stop@v1".to_string(),
            description: "Grants: stop_proxy.".to_string(),
        },
    );
    schema.capabilities.insert(
        "cap.network.proxy.configure@v1".to_string(),
        op_state_store::CapabilityDecl {
            id: "cap.network.proxy.configure@v1".to_string(),
            description: "Grants: configure.".to_string(),
        },
    );

    schema
}

#[cfg(test)]
mod fail_closed_tests {
    use super::*;

    #[tokio::test]
    async fn generic_lifecycle_never_returns_a_false_receipt() {
        let plugin = ProxyServerPlugin::new();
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
    crate::default_registry::PluginReg::new("proxy_server", |_ctx| std::sync::Arc::new(ProxyServerPlugin::new()))
}

// Source-owned Jev field context. Candidate classifications require review.
inventory::submit! {
    op_blob::field_context::PluginFieldContexts {
        plugin_id: "proxy_server",
        contract_sha256: "7ae2a4fe595b93b88d525a5fa5464bb126886b5291b0fa70154eea7ded99a896",
        annotations_json: r####"{"version":2,"runs":[{"model":"jev-1.16.0","questions_sha256":"ccbfe5b0f3852cf895b03e49d8f616019e7b471535a6ecde2ba77def254c27a3","date":"2026-12-28"}],"categories":["networking_infrastructure_systems","enumerations_sets_choice","identifiers_references","devops_cloud_sre"],"types":["ip_address","version","name","port"],"restricted_reasons":["network"],"labels":[
{"run":0,"secret":["no",260,"contents"],"personal":["no",40,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:configure#/methods/configure/args"]},
{"run":0,"secret":["no",90,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_input:configure#/methods/configure/args/additionalProperties"]},
{"run":0,"category":0,"type":[0,970],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"yes","reasons":[0],"targets":["method_input:configure#/methods/configure/args/properties/bind_address"]},
{"run":0,"category":1,"secret":["no",10,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:configure#/methods/configure/args/properties/enabled"]},
{"run":0,"category":2,"type":[1,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:configure#/methods/configure/args/properties/expected_revision"]},
{"run":0,"category":2,"type":[2,880],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:configure#/methods/configure/args/properties/name"]},
{"run":0,"category":0,"type":[3,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:configure#/methods/configure/args/properties/port"]},
{"run":0,"category":0,"type":[3,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:configure#/methods/configure/args/properties/upstream"]},
{"run":0,"secret":["no",160,"contents"],"personal":["no",70,"contents"],"restricted":"no","targets":["method_input:start_proxy#/methods/start_proxy/args"]},
{"run":0,"secret":["no",70,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_input:start_proxy#/methods/start_proxy/args/additionalProperties"]},
{"run":0,"category":2,"type":[1,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:start_proxy#/methods/start_proxy/args/properties/expected_revision"]},
{"run":0,"category":2,"type":[2,850],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:start_proxy#/methods/start_proxy/args/properties/name"]},
{"run":0,"category":0,"type":[3,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:start_proxy#/methods/start_proxy/args/properties/port"]},
{"run":0,"secret":["no",40,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_input:stop_proxy#/methods/stop_proxy/args"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_input:stop_proxy#/methods/stop_proxy/args/additionalProperties"]},
{"run":0,"category":2,"type":[1,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:stop_proxy#/methods/stop_proxy/args/properties/expected_revision"]},
{"run":0,"category":2,"type":[2,910],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:stop_proxy#/methods/stop_proxy/args/properties/name"]},
{"run":0,"secret":["no",230,"contents"],"personal":["no",30,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:configure#/methods/configure/returns"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",0,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:configure#/methods/configure/returns/$defs/ProxyConfig","method_result:start_proxy#/methods/start_proxy/returns/$defs/ProxyConfig","method_result:stop_proxy#/methods/stop_proxy/returns/$defs/ProxyConfig","state#/fields/proxies/field_type/json_schema/$defs/ProxyConfig"]},
{"run":0,"secret":["no",140,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_result:configure#/methods/configure/returns/$defs/ProxyConfig/additionalProperties","method_result:start_proxy#/methods/start_proxy/returns/$defs/ProxyConfig/additionalProperties","method_result:stop_proxy#/methods/stop_proxy/returns/$defs/ProxyConfig/additionalProperties","state#/fields/proxies/field_type/json_schema/$defs/ProxyConfig/additionalProperties"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"yes","reasons":[0],"targets":["method_result:configure#/methods/configure/returns/$defs/ProxyConfig/properties/bind_address","method_result:start_proxy#/methods/start_proxy/returns/$defs/ProxyConfig/properties/bind_address","method_result:stop_proxy#/methods/stop_proxy/returns/$defs/ProxyConfig/properties/bind_address","state#/fields/proxies/field_type/json_schema/$defs/ProxyConfig/properties/bind_address"]},
{"run":0,"category":3,"secret":["no",10,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:configure#/methods/configure/returns/$defs/ProxyConfig/properties/enabled","method_result:start_proxy#/methods/start_proxy/returns/$defs/ProxyConfig/properties/enabled","method_result:stop_proxy#/methods/stop_proxy/returns/$defs/ProxyConfig/properties/enabled","state#/fields/proxies/field_type/json_schema/$defs/ProxyConfig/properties/enabled"]},
{"run":0,"category":0,"type":[3,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:configure#/methods/configure/returns/$defs/ProxyConfig/properties/port","method_result:start_proxy#/methods/start_proxy/returns/$defs/ProxyConfig/properties/port","method_result:stop_proxy#/methods/stop_proxy/returns/$defs/ProxyConfig/properties/port","state#/fields/proxies/field_type/json_schema/$defs/ProxyConfig/properties/port"]},
{"run":0,"category":0,"type":[3,990],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:configure#/methods/configure/returns/$defs/ProxyConfig/properties/upstream","method_result:start_proxy#/methods/start_proxy/returns/$defs/ProxyConfig/properties/upstream","method_result:stop_proxy#/methods/stop_proxy/returns/$defs/ProxyConfig/properties/upstream","state#/fields/proxies/field_type/json_schema/$defs/ProxyConfig/properties/upstream"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",10,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:configure#/methods/configure/returns/$defs/ProxyStatus","method_result:start_proxy#/methods/start_proxy/returns/$defs/ProxyStatus","method_result:stop_proxy#/methods/stop_proxy/returns/$defs/ProxyStatus","state#/fields/proxies/field_type/json_schema/$defs/ProxyStatus"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_result:configure#/methods/configure/returns/$defs/ProxyStatus/additionalProperties","method_result:start_proxy#/methods/start_proxy/returns/$defs/ProxyStatus/additionalProperties","method_result:stop_proxy#/methods/stop_proxy/returns/$defs/ProxyStatus/additionalProperties","state#/fields/proxies/field_type/json_schema/$defs/ProxyStatus/additionalProperties"]},
{"run":0,"category":0,"type":[3,830],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:configure#/methods/configure/returns/$defs/ProxyStatus/properties/bound_address","method_result:start_proxy#/methods/start_proxy/returns/$defs/ProxyStatus/properties/bound_address","method_result:stop_proxy#/methods/stop_proxy/returns/$defs/ProxyStatus/properties/bound_address","state#/fields/proxies/field_type/json_schema/$defs/ProxyStatus/properties/bound_address"]},
{"run":0,"secret":["no",350,"contents"],"personal":["no",10,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:configure#/methods/configure/returns/$defs/ProxyStatus/properties/config","method_result:start_proxy#/methods/start_proxy/returns/$defs/ProxyStatus/properties/config","method_result:stop_proxy#/methods/stop_proxy/returns/$defs/ProxyStatus/properties/config","state#/fields/proxies/field_type/json_schema/$defs/ProxyStatus/properties/config"]},
{"run":0,"category":1,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:configure#/methods/configure/returns/$defs/ProxyStatus/properties/running","method_result:start_proxy#/methods/start_proxy/returns/$defs/ProxyStatus/properties/running","method_result:stop_proxy#/methods/stop_proxy/returns/$defs/ProxyStatus/properties/running","state#/fields/proxies/field_type/json_schema/$defs/ProxyStatus/properties/running"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:configure#/methods/configure/returns/additionalProperties"]},
{"run":0,"category":2,"type":[2,960],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:configure#/methods/configure/returns/properties/name"]},
{"run":0,"category":2,"type":[1,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:configure#/methods/configure/returns/properties/revision"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:configure#/methods/configure/returns/properties/status"]},
{"run":0,"secret":["no",200,"contents"],"personal":["no",40,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:start_proxy#/methods/start_proxy/returns"]},
{"run":0,"secret":["no",50,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:start_proxy#/methods/start_proxy/returns/additionalProperties"]},
{"run":0,"category":2,"type":[2,990],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:start_proxy#/methods/start_proxy/returns/properties/name"]},
{"run":0,"category":2,"type":[1,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:start_proxy#/methods/start_proxy/returns/properties/revision"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",10,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:start_proxy#/methods/start_proxy/returns/properties/status"]},
{"run":0,"secret":["no",60,"contents"],"personal":["no",30,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:stop_proxy#/methods/stop_proxy/returns"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:stop_proxy#/methods/stop_proxy/returns/additionalProperties"]},
{"run":0,"category":2,"type":[2,980],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:stop_proxy#/methods/stop_proxy/returns/properties/name"]},
{"run":0,"category":2,"type":[1,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:stop_proxy#/methods/stop_proxy/returns/properties/revision"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:stop_proxy#/methods/stop_proxy/returns/properties/status"]},
{"run":0,"secret":["no",50,"contents"],"personal":["no",10,"contents"],"restricted":"yes","reasons":[0],"targets":["state#/fields/proxies"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"yes","reasons":[0],"targets":["state#/fields/proxies/field_type/json_schema"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",20,"contents"],"restricted":"yes","reasons":[0],"targets":["state#/fields/proxies/field_type/json_schema/additionalProperties"]},
{"run":0,"category":2,"type":[1,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/revision"]}
]}"####,
    }
}
// End source-owned Jev field context.
