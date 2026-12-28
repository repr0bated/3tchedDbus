//! Canonical schema for decoy-owned Linux kernel WireGuard administration.

use anyhow::Result;
use async_trait::async_trait;
use op_state::{ApplyResult, Checkpoint, DiffMetadata, PluginCapabilities, StateDiff, StatePlugin};
use op_state_store::{CapabilityDecl, PluginSchema, SideEffect};
use serde::{Deserialize, Serialize};
use simd_json::OwnedValue as Value;

use super::plugin_scaffold_helpers::method_decl_from_schemars_with_output;

const PLUGIN_NAME: &str = "wireguard";
const PLUGIN_VERSION: &str = "2.0.0";
const PLUGIN_CATEGORY: &str = "network";
const PLUGIN_DESCRIPTION: &str = "Decoy-owned Linux kernel WireGuard interface state";
const PLUGIN_DISPLAY_NAME: &str = "GB.Wireguard";

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.network.plugin.wireguard.schema@v2"))]
#[schemars(extend("x-oscal-category" = "network"))]
pub struct WireGuardState {
    /// Complete sanitized kernel readback for allowlisted interfaces.
    #[serde(default)]
    #[schemars(extend("x-opdbus-exact-json-schema" = true))]
    pub interfaces: Vec<WireGuardInterface>,
}

/// Sanitized kernel interface readback. Secret keys are structurally absent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WireGuardInterface {
    pub name: String,
    pub public_key: Option<String>,
    pub listen_port: Option<u16>,
    pub fwmark: Option<u32>,
    #[serde(default)]
    #[schemars(extend("x-opdbus-exact-json-schema" = true))]
    pub peers: Vec<WireGuardPeer>,
}

/// Sanitized kernel peer readback. The preshared key is never represented.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WireGuardPeer {
    pub public_key: String,
    #[serde(default)]
    #[schemars(extend("x-opdbus-exact-json-schema" = true))]
    pub allowed_ips: Vec<String>,
    pub endpoint: Option<String>,
    pub persistent_keepalive: Option<u16>,
    pub latest_handshake_unix: Option<i64>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WireGuardPeerConfig {
    pub public_key: String,
    #[serde(default)]
    #[schemars(extend("x-opdbus-exact-json-schema" = true))]
    pub allowed_ips: Vec<String>,
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(default)]
    pub persistent_keepalive: Option<u16>,
    #[serde(default)]
    #[schemars(extend("x-secret" = true))]
    pub preshared_key: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WireGuardDeviceConfig {
    #[serde(default)]
    #[schemars(extend("x-secret" = true))]
    pub private_key: Option<String>,
    #[serde(default)]
    pub listen_port: Option<u16>,
    #[serde(default)]
    pub fwmark: Option<u32>,
    #[serde(default)]
    #[schemars(extend("x-opdbus-exact-json-schema" = true))]
    pub peers: Vec<WireGuardPeerConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SetDeviceInput {
    pub interface: String,
    #[serde(default)]
    #[schemars(extend("x-secret" = true))]
    pub private_key: Option<String>,
    #[serde(default)]
    pub listen_port: Option<u16>,
    #[serde(default)]
    pub fwmark: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetDeviceInput {
    pub interface: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct GetDeviceOutput {
    pub interface: Option<WireGuardInterface>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SetDeviceOutput {
    pub interface: WireGuardInterface,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct AddPeerInput {
    pub interface: String,
    #[serde(flatten)]
    pub peer: WireGuardPeerConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RemovePeerInput {
    pub interface: String,
    pub public_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListPeersInput {
    pub interface: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ListPeersOutput {
    #[schemars(extend("x-opdbus-exact-json-schema" = true))]
    pub peers: Vec<WireGuardPeer>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct PeerMutationOutput {
    pub interface: WireGuardInterface,
    pub peer: Option<WireGuardPeer>,
    pub changed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SetConfigInput {
    pub interface: String,
    #[schemars(extend("x-opdbus-exact-json-schema" = true))]
    pub config: WireGuardDeviceConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SetConfigOutput {
    pub interface: WireGuardInterface,
}

pub struct WireGuardPlugin;
impl Default for WireGuardPlugin {
    fn default() -> Self {
        Self
    }
}
impl WireGuardPlugin {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl StatePlugin for WireGuardPlugin {
    fn name(&self) -> &str {
        PLUGIN_NAME
    }
    fn version(&self) -> &str {
        PLUGIN_VERSION
    }
    fn schema(&self) -> Option<PluginSchema> {
        Some(wireguard_schema().subsidiary(|capability| matches!(capability, "wireguard.read")))
    }
    async fn calculate_diff(&self, _current: &Value, _desired: &Value) -> Result<StateDiff> {
        Ok(StateDiff {
            plugin: PLUGIN_NAME.into(),
            actions: vec![],
            metadata: DiffMetadata {
                timestamp: chrono::Utc::now().timestamp(),
                current_hash: "unknown".into(),
                desired_hash: "unknown".into(),
            },
        })
    }
    async fn apply_state(&self, _diff: &StateDiff) -> Result<ApplyResult> {
        anyhow::bail!("WireGuard effects are accepted only by the authenticated decoy D-Bus owner")
    }
    async fn verify_state(&self, _desired: &Value) -> Result<bool> {
        anyhow::bail!("WireGuard verification requires decoy kernel readback")
    }
    async fn create_checkpoint(&self) -> Result<Checkpoint> {
        anyhow::bail!("WireGuard checkpointing is not supported")
    }
    async fn rollback(&self, _checkpoint: &Checkpoint) -> Result<()> {
        anyhow::bail!("WireGuard rollback is not supported")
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

pub fn wireguard_schema() -> PluginSchema {
    let root =
        serde_json::to_value(schemars::schema_for!(WireGuardState)).expect("schema serializes");
    let mut schema = super::schemars_adapter::plugin_schema_from_json(
        PLUGIN_NAME,
        PLUGIN_VERSION,
        PLUGIN_DESCRIPTION,
        &root,
    );
    schema.category = PLUGIN_CATEGORY.into();
    schema.display_name = Some(PLUGIN_DISPLAY_NAME.into());
    macro_rules! method {
        ($id:literal, $input:ty, $output:ty, $effect:expr_2021, $idem:expr_2021, $cap:literal, $subid:literal) => {
            schema.methods.insert(
                $id.into(),
                method_decl_from_schemars_with_output::<$input, $output>(
                    $id, $effect, $idem, $cap, $subid,
                ),
            );
        };
    }
    method!(
        "set_device",
        SetDeviceInput,
        SetDeviceOutput,
        SideEffect::Mutation,
        false,
        "wireguard.write",
        "mut.network.wireguard.device.set@v2"
    );
    method!(
        "get_device",
        GetDeviceInput,
        GetDeviceOutput,
        SideEffect::Read,
        true,
        "wireguard.read",
        "obs.network.wireguard.device.get@v2"
    );
    method!(
        "add_peer",
        AddPeerInput,
        PeerMutationOutput,
        SideEffect::Mutation,
        false,
        "wireguard.write",
        "mut.network.wireguard.peer.add@v2"
    );
    method!(
        "remove_peer",
        RemovePeerInput,
        PeerMutationOutput,
        SideEffect::Mutation,
        false,
        "wireguard.write",
        "mut.network.wireguard.peer.remove@v2"
    );
    method!(
        "list_peers",
        ListPeersInput,
        ListPeersOutput,
        SideEffect::Read,
        true,
        "wireguard.read",
        "obs.network.wireguard.peers.list@v2"
    );
    method!(
        "set_config",
        SetConfigInput,
        SetConfigOutput,
        SideEffect::Mutation,
        false,
        "wireguard.write",
        "mut.network.wireguard.config.set@v2"
    );
    schema.capabilities.insert(
        "wireguard.write".into(),
        CapabilityDecl {
            id: "wireguard.write".into(),
            description: "Grants: set_device, add_peer, remove_peer, set_config.".into(),
        },
    );
    schema.capabilities.insert(
        "wireguard.read".into(),
        CapabilityDecl {
            id: "wireguard.read".into(),
            description: "Grants: get_device, list_peers.".into(),
        },
    );
    schema
}

inventory::submit! { crate::default_registry::PluginReg::new(PLUGIN_NAME, |_ctx| std::sync::Arc::new(WireGuardPlugin::new())) }

// Source-owned Jev field context. Candidate classifications require review.
inventory::submit! {
    op_blob::field_context::PluginFieldContexts {
        plugin_id: "wireguard",
        contract_sha256: "3f13ada22d06e865e911796c76c79c52e9f2ecddaefb1d6a8f666f1c52c1ed16",
        annotations_json: r####"{"version":2,"runs":[{"model":"jev-1.16.0","questions_sha256":"0a5160d4589820c736adc0a1d03bdc002aac6628ec8160ae26670c6a4ffa90a4","date":"2026-12-28","skill_sha256":"90ac7564176c66665ba7f279f1f29cb7f7c6940b7ce9f561eea10c66e3082520"}],"categories":["networking_infrastructure_systems","identifiers_references","temporal_date_time","security_secrets_cryptography","enumerations_sets_choice","quantities","devops_cloud_sre","coding_vcs_software_architecture"],"types":["cidr","port","duration","password","public_key","name","private_key","timestamp","vpn_peer"],"restricted_reasons":["network","secret"],"labels":[
{"run":0,"secret":["yes",440,"contents"],"personal":["no",620,"contents"],"restricted":"yes","reasons":[0,1],"targets":["method_input:add_peer#/methods/add_peer/args"]},
{"run":0,"category":0,"type":[0,970],"secret":["no",0,"contents"],"personal":["no",20,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:add_peer#/methods/add_peer/args/properties/allowed_ips"]},
{"run":0,"category":0,"type":[0,970],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"yes","reasons":[0],"targets":["method_input:add_peer#/methods/add_peer/args/properties/allowed_ips/items"]},
{"run":0,"category":0,"type":[1,760],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:add_peer#/methods/add_peer/args/properties/endpoint"]},
{"run":0,"category":1,"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["method_input:add_peer#/methods/add_peer/args/properties/interface"]},
{"run":0,"category":2,"type":[2,960],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:add_peer#/methods/add_peer/args/properties/persistent_keepalive"]},
{"run":0,"category":3,"type":[3,740],"secret":["yes",930,"panel"],"personal":["no",40,"panel"],"restricted":"yes","reasons":[1],"targets":["method_input:add_peer#/methods/add_peer/args/properties/preshared_key"]},
{"run":0,"category":0,"type":[4,1000],"secret":["no",10,"model"],"personal":["no",280,"model"],"restricted":"unresolved","targets":["method_input:add_peer#/methods/add_peer/args/properties/public_key"]},
{"run":0,"secret":["no",40,"contents"],"personal":["no",90,"contents"],"restricted":"no","targets":["method_input:get_device#/methods/get_device/args"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_input:get_device#/methods/get_device/args/additionalProperties"]},
{"run":0,"category":1,"type":[5,850],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:get_device#/methods/get_device/args/properties/interface"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",120,"contents"],"restricted":"no","targets":["method_input:list_peers#/methods/list_peers/args"]},
{"run":0,"secret":["no",40,"schema"],"personal":["no",60,"schema"],"restricted":"no","targets":["method_input:list_peers#/methods/list_peers/args/additionalProperties"]},
{"run":0,"category":1,"type":[5,850],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:list_peers#/methods/list_peers/args/properties/interface"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",350,"contents"],"restricted":"unresolved","targets":["method_input:remove_peer#/methods/remove_peer/args"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",100,"schema"],"restricted":"no","targets":["method_input:remove_peer#/methods/remove_peer/args/additionalProperties"]},
{"run":0,"category":1,"type":[5,790],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:remove_peer#/methods/remove_peer/args/properties/interface"]},
{"run":0,"category":0,"type":[4,990],"secret":["no",10,"model"],"personal":["no",240,"model"],"restricted":"unresolved","targets":["method_input:remove_peer#/methods/remove_peer/args/properties/public_key"]},
{"run":0,"secret":["yes",730,"contents"],"personal":["no",80,"contents"],"restricted":"yes","reasons":[0,1],"targets":["method_input:set_config#/methods/set_config/args"]},
{"run":0,"secret":["yes",540,"contents"],"personal":["no",30,"contents"],"restricted":"yes","reasons":[0,1],"targets":["method_input:set_config#/methods/set_config/args/$defs/WireGuardDeviceConfig"]},
{"run":0,"secret":["no",300,"schema"],"personal":["no",60,"schema"],"restricted":"no","targets":["method_input:set_config#/methods/set_config/args/$defs/WireGuardDeviceConfig/additionalProperties"]},
{"run":0,"category":4,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:set_config#/methods/set_config/args/$defs/WireGuardDeviceConfig/properties/fwmark"]},
{"run":0,"category":0,"type":[1,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:set_config#/methods/set_config/args/$defs/WireGuardDeviceConfig/properties/listen_port"]},
{"run":0,"secret":["yes",310,"contents"],"personal":["no",110,"contents"],"restricted":"yes","reasons":[0,1],"targets":["method_input:set_config#/methods/set_config/args/$defs/WireGuardDeviceConfig/properties/peers"]},
{"run":0,"secret":["yes",560,"contents"],"personal":["no",140,"contents"],"restricted":"yes","reasons":[0,1],"targets":["method_input:set_config#/methods/set_config/args/$defs/WireGuardDeviceConfig/properties/peers/items"]},
{"run":0,"category":3,"type":[6,1000],"secret":["yes",1000,"panel"],"personal":["no",60,"panel"],"restricted":"yes","reasons":[1],"targets":["method_input:set_config#/methods/set_config/args/$defs/WireGuardDeviceConfig/properties/private_key"]},
{"run":0,"secret":["yes",440,"contents"],"personal":["no",110,"contents"],"restricted":"yes","reasons":[0,1],"targets":["method_input:set_config#/methods/set_config/args/$defs/WireGuardPeerConfig"]},
{"run":0,"secret":["no",230,"schema"],"personal":["no",90,"schema"],"restricted":"no","targets":["method_input:set_config#/methods/set_config/args/$defs/WireGuardPeerConfig/additionalProperties"]},
{"run":0,"category":0,"type":[0,980],"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:set_config#/methods/set_config/args/$defs/WireGuardPeerConfig/properties/allowed_ips"]},
{"run":0,"category":0,"type":[0,990],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"yes","reasons":[0],"targets":["method_input:set_config#/methods/set_config/args/$defs/WireGuardPeerConfig/properties/allowed_ips/items"]},
{"run":0,"category":0,"type":[1,800],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:set_config#/methods/set_config/args/$defs/WireGuardPeerConfig/properties/endpoint"]},
{"run":0,"category":2,"type":[2,960],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:set_config#/methods/set_config/args/$defs/WireGuardPeerConfig/properties/persistent_keepalive"]},
{"run":0,"category":3,"type":[3,710],"secret":["yes",890,"panel"],"personal":["no",30,"panel"],"restricted":"yes","reasons":[1],"targets":["method_input:set_config#/methods/set_config/args/$defs/WireGuardPeerConfig/properties/preshared_key"]},
{"run":0,"category":0,"type":[4,1000],"secret":["no",10,"model"],"personal":["no",220,"model"],"restricted":"unresolved","targets":["method_input:set_config#/methods/set_config/args/$defs/WireGuardPeerConfig/properties/public_key"]},
{"run":0,"secret":["no",300,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_input:set_config#/methods/set_config/args/additionalProperties"]},
{"run":0,"secret":["yes",840,"contents"],"personal":["no",30,"contents"],"restricted":"yes","reasons":[0,1],"targets":["method_input:set_config#/methods/set_config/args/properties/config"]},
{"run":0,"category":1,"type":[5,710],"secret":["no",140,"panel"],"personal":["no",10,"panel"],"restricted":"no","targets":["method_input:set_config#/methods/set_config/args/properties/interface"]},
{"run":0,"secret":["yes",250,"contents"],"personal":["no",140,"contents"],"restricted":"yes","reasons":[1],"targets":["method_input:set_device#/methods/set_device/args"]},
{"run":0,"secret":["no",170,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_input:set_device#/methods/set_device/args/additionalProperties"]},
{"run":0,"category":4,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:set_device#/methods/set_device/args/properties/fwmark"]},
{"run":0,"category":1,"type":[5,870],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:set_device#/methods/set_device/args/properties/interface"]},
{"run":0,"category":0,"type":[1,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:set_device#/methods/set_device/args/properties/listen_port"]},
{"run":0,"category":3,"type":[6,1000],"secret":["yes",1000,"panel"],"personal":["no",60,"panel"],"restricted":"yes","reasons":[1],"targets":["method_input:set_device#/methods/set_device/args/properties/private_key"]},
{"run":0,"secret":["no",760,"contents"],"personal":["no",450,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:add_peer#/methods/add_peer/returns"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:add_peer#/methods/add_peer/returns/$defs/WireGuardInterface","method_result:get_device#/methods/get_device/returns/$defs/WireGuardInterface","method_result:remove_peer#/methods/remove_peer/returns/$defs/WireGuardInterface","method_result:set_config#/methods/set_config/returns/$defs/WireGuardInterface","method_result:set_device#/methods/set_device/returns/$defs/WireGuardInterface","state#/fields/interfaces/field_type/json_schema/$defs/WireGuardInterface"]},
{"run":0,"secret":["no",230,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_result:add_peer#/methods/add_peer/returns/$defs/WireGuardInterface/additionalProperties","method_result:get_device#/methods/get_device/returns/$defs/WireGuardInterface/additionalProperties","method_result:remove_peer#/methods/remove_peer/returns/$defs/WireGuardInterface/additionalProperties","method_result:set_config#/methods/set_config/returns/$defs/WireGuardInterface/additionalProperties","method_result:set_device#/methods/set_device/returns/$defs/WireGuardInterface/additionalProperties","state#/fields/interfaces/field_type/json_schema/$defs/WireGuardInterface/additionalProperties"]},
{"run":0,"category":4,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:add_peer#/methods/add_peer/returns/$defs/WireGuardInterface/properties/fwmark","method_result:get_device#/methods/get_device/returns/$defs/WireGuardInterface/properties/fwmark","method_result:remove_peer#/methods/remove_peer/returns/$defs/WireGuardInterface/properties/fwmark","method_result:set_config#/methods/set_config/returns/$defs/WireGuardInterface/properties/fwmark","method_result:set_device#/methods/set_device/returns/$defs/WireGuardInterface/properties/fwmark","state#/fields/interfaces/field_type/json_schema/$defs/WireGuardInterface/properties/fwmark"]},
{"run":0,"category":0,"type":[1,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:add_peer#/methods/add_peer/returns/$defs/WireGuardInterface/properties/listen_port","method_result:get_device#/methods/get_device/returns/$defs/WireGuardInterface/properties/listen_port","method_result:remove_peer#/methods/remove_peer/returns/$defs/WireGuardInterface/properties/listen_port","method_result:set_config#/methods/set_config/returns/$defs/WireGuardInterface/properties/listen_port","method_result:set_device#/methods/set_device/returns/$defs/WireGuardInterface/properties/listen_port","state#/fields/interfaces/field_type/json_schema/$defs/WireGuardInterface/properties/listen_port"]},
{"run":0,"category":1,"type":[5,980],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:add_peer#/methods/add_peer/returns/$defs/WireGuardInterface/properties/name","method_result:get_device#/methods/get_device/returns/$defs/WireGuardInterface/properties/name","method_result:remove_peer#/methods/remove_peer/returns/$defs/WireGuardInterface/properties/name","method_result:set_config#/methods/set_config/returns/$defs/WireGuardInterface/properties/name","method_result:set_device#/methods/set_device/returns/$defs/WireGuardInterface/properties/name","state#/fields/interfaces/field_type/json_schema/$defs/WireGuardInterface/properties/name"]},
{"run":0,"secret":["no",620,"contents"],"personal":["no",150,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:add_peer#/methods/add_peer/returns/$defs/WireGuardInterface/properties/peers","method_result:get_device#/methods/get_device/returns/$defs/WireGuardInterface/properties/peers","method_result:remove_peer#/methods/remove_peer/returns/$defs/WireGuardInterface/properties/peers","method_result:set_config#/methods/set_config/returns/$defs/WireGuardInterface/properties/peers","method_result:set_device#/methods/set_device/returns/$defs/WireGuardInterface/properties/peers","state#/fields/interfaces/field_type/json_schema/$defs/WireGuardInterface/properties/peers"]},
{"run":0,"secret":["no",590,"contents"],"personal":["no",120,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:add_peer#/methods/add_peer/returns/$defs/WireGuardInterface/properties/peers/items","method_result:get_device#/methods/get_device/returns/$defs/WireGuardInterface/properties/peers/items","method_result:remove_peer#/methods/remove_peer/returns/$defs/WireGuardInterface/properties/peers/items","method_result:set_config#/methods/set_config/returns/$defs/WireGuardInterface/properties/peers/items","method_result:set_device#/methods/set_device/returns/$defs/WireGuardInterface/properties/peers/items","state#/fields/interfaces/field_type/json_schema/$defs/WireGuardInterface/properties/peers/items"]},
{"run":0,"category":0,"type":[4,1000],"secret":["no",10,"model"],"personal":["no",60,"model"],"restricted":"no","targets":["method_result:add_peer#/methods/add_peer/returns/$defs/WireGuardInterface/properties/public_key","method_result:get_device#/methods/get_device/returns/$defs/WireGuardInterface/properties/public_key","method_result:remove_peer#/methods/remove_peer/returns/$defs/WireGuardInterface/properties/public_key","method_result:set_config#/methods/set_config/returns/$defs/WireGuardInterface/properties/public_key","method_result:set_device#/methods/set_device/returns/$defs/WireGuardInterface/properties/public_key","state#/fields/interfaces/field_type/json_schema/$defs/WireGuardInterface/properties/public_key"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",160,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:add_peer#/methods/add_peer/returns/$defs/WireGuardPeer","method_result:get_device#/methods/get_device/returns/$defs/WireGuardPeer","method_result:list_peers#/methods/list_peers/returns/$defs/WireGuardPeer","method_result:remove_peer#/methods/remove_peer/returns/$defs/WireGuardPeer","method_result:set_config#/methods/set_config/returns/$defs/WireGuardPeer","method_result:set_device#/methods/set_device/returns/$defs/WireGuardPeer","state#/fields/interfaces/field_type/json_schema/$defs/WireGuardPeer"]},
{"run":0,"secret":["no",290,"schema"],"personal":["no",90,"schema"],"restricted":"no","targets":["method_result:add_peer#/methods/add_peer/returns/$defs/WireGuardPeer/additionalProperties","method_result:get_device#/methods/get_device/returns/$defs/WireGuardPeer/additionalProperties","method_result:list_peers#/methods/list_peers/returns/$defs/WireGuardPeer/additionalProperties","method_result:remove_peer#/methods/remove_peer/returns/$defs/WireGuardPeer/additionalProperties","method_result:set_config#/methods/set_config/returns/$defs/WireGuardPeer/additionalProperties","method_result:set_device#/methods/set_device/returns/$defs/WireGuardPeer/additionalProperties","state#/fields/interfaces/field_type/json_schema/$defs/WireGuardPeer/additionalProperties"]},
{"run":0,"category":0,"type":[0,970],"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:add_peer#/methods/add_peer/returns/$defs/WireGuardPeer/properties/allowed_ips","method_result:get_device#/methods/get_device/returns/$defs/WireGuardPeer/properties/allowed_ips","method_result:list_peers#/methods/list_peers/returns/$defs/WireGuardPeer/properties/allowed_ips","method_result:remove_peer#/methods/remove_peer/returns/$defs/WireGuardPeer/properties/allowed_ips","method_result:set_config#/methods/set_config/returns/$defs/WireGuardPeer/properties/allowed_ips","method_result:set_device#/methods/set_device/returns/$defs/WireGuardPeer/properties/allowed_ips","state#/fields/interfaces/field_type/json_schema/$defs/WireGuardPeer/properties/allowed_ips"]},
{"run":0,"category":0,"type":[0,990],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"yes","reasons":[0],"targets":["method_result:add_peer#/methods/add_peer/returns/$defs/WireGuardPeer/properties/allowed_ips/items","method_result:get_device#/methods/get_device/returns/$defs/WireGuardPeer/properties/allowed_ips/items","method_result:list_peers#/methods/list_peers/returns/$defs/WireGuardPeer/properties/allowed_ips/items","method_result:remove_peer#/methods/remove_peer/returns/$defs/WireGuardPeer/properties/allowed_ips/items","method_result:set_config#/methods/set_config/returns/$defs/WireGuardPeer/properties/allowed_ips/items","method_result:set_device#/methods/set_device/returns/$defs/WireGuardPeer/properties/allowed_ips/items","state#/fields/interfaces/field_type/json_schema/$defs/WireGuardPeer/properties/allowed_ips/items"]},
{"run":0,"category":0,"type":[1,730],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:add_peer#/methods/add_peer/returns/$defs/WireGuardPeer/properties/endpoint","method_result:get_device#/methods/get_device/returns/$defs/WireGuardPeer/properties/endpoint","method_result:list_peers#/methods/list_peers/returns/$defs/WireGuardPeer/properties/endpoint","method_result:remove_peer#/methods/remove_peer/returns/$defs/WireGuardPeer/properties/endpoint","method_result:set_config#/methods/set_config/returns/$defs/WireGuardPeer/properties/endpoint","method_result:set_device#/methods/set_device/returns/$defs/WireGuardPeer/properties/endpoint","state#/fields/interfaces/field_type/json_schema/$defs/WireGuardPeer/properties/endpoint"]},
{"run":0,"category":2,"type":[7,1000],"secret":["no",10,"model"],"personal":["no",40,"model"],"restricted":"no","targets":["method_result:add_peer#/methods/add_peer/returns/$defs/WireGuardPeer/properties/latest_handshake_unix","method_result:get_device#/methods/get_device/returns/$defs/WireGuardPeer/properties/latest_handshake_unix","method_result:list_peers#/methods/list_peers/returns/$defs/WireGuardPeer/properties/latest_handshake_unix","method_result:remove_peer#/methods/remove_peer/returns/$defs/WireGuardPeer/properties/latest_handshake_unix","method_result:set_config#/methods/set_config/returns/$defs/WireGuardPeer/properties/latest_handshake_unix","method_result:set_device#/methods/set_device/returns/$defs/WireGuardPeer/properties/latest_handshake_unix","state#/fields/interfaces/field_type/json_schema/$defs/WireGuardPeer/properties/latest_handshake_unix"]},
{"run":0,"category":2,"type":[2,950],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:add_peer#/methods/add_peer/returns/$defs/WireGuardPeer/properties/persistent_keepalive","method_result:get_device#/methods/get_device/returns/$defs/WireGuardPeer/properties/persistent_keepalive","method_result:list_peers#/methods/list_peers/returns/$defs/WireGuardPeer/properties/persistent_keepalive","method_result:remove_peer#/methods/remove_peer/returns/$defs/WireGuardPeer/properties/persistent_keepalive","method_result:set_config#/methods/set_config/returns/$defs/WireGuardPeer/properties/persistent_keepalive","method_result:set_device#/methods/set_device/returns/$defs/WireGuardPeer/properties/persistent_keepalive","state#/fields/interfaces/field_type/json_schema/$defs/WireGuardPeer/properties/persistent_keepalive"]},
{"run":0,"category":0,"type":[4,1000],"secret":["no",10,"model"],"personal":["no",180,"model"],"restricted":"no","targets":["method_result:add_peer#/methods/add_peer/returns/$defs/WireGuardPeer/properties/public_key","method_result:get_device#/methods/get_device/returns/$defs/WireGuardPeer/properties/public_key","method_result:list_peers#/methods/list_peers/returns/$defs/WireGuardPeer/properties/public_key","method_result:remove_peer#/methods/remove_peer/returns/$defs/WireGuardPeer/properties/public_key","method_result:set_config#/methods/set_config/returns/$defs/WireGuardPeer/properties/public_key","method_result:set_device#/methods/set_device/returns/$defs/WireGuardPeer/properties/public_key","state#/fields/interfaces/field_type/json_schema/$defs/WireGuardPeer/properties/public_key"]},
{"run":0,"category":5,"secret":["no",0,"model"],"personal":["no",40,"model"],"restricted":"no","targets":["method_result:add_peer#/methods/add_peer/returns/$defs/WireGuardPeer/properties/rx_bytes","method_result:get_device#/methods/get_device/returns/$defs/WireGuardPeer/properties/rx_bytes","method_result:list_peers#/methods/list_peers/returns/$defs/WireGuardPeer/properties/rx_bytes","method_result:remove_peer#/methods/remove_peer/returns/$defs/WireGuardPeer/properties/rx_bytes","method_result:set_config#/methods/set_config/returns/$defs/WireGuardPeer/properties/rx_bytes","method_result:set_device#/methods/set_device/returns/$defs/WireGuardPeer/properties/rx_bytes","state#/fields/interfaces/field_type/json_schema/$defs/WireGuardPeer/properties/rx_bytes"]},
{"run":0,"category":5,"secret":["no",0,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_result:add_peer#/methods/add_peer/returns/$defs/WireGuardPeer/properties/tx_bytes","method_result:get_device#/methods/get_device/returns/$defs/WireGuardPeer/properties/tx_bytes","method_result:list_peers#/methods/list_peers/returns/$defs/WireGuardPeer/properties/tx_bytes","method_result:remove_peer#/methods/remove_peer/returns/$defs/WireGuardPeer/properties/tx_bytes","method_result:set_config#/methods/set_config/returns/$defs/WireGuardPeer/properties/tx_bytes","method_result:set_device#/methods/set_device/returns/$defs/WireGuardPeer/properties/tx_bytes","state#/fields/interfaces/field_type/json_schema/$defs/WireGuardPeer/properties/tx_bytes"]},
{"run":0,"category":4,"secret":["no",0,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:add_peer#/methods/add_peer/returns/properties/changed"]},
{"run":0,"secret":["no",650,"contents"],"personal":["no",10,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:add_peer#/methods/add_peer/returns/properties/interface"]},
{"run":0,"secret":["no",560,"contents"],"personal":["no",270,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:add_peer#/methods/add_peer/returns/properties/peer"]},
{"run":0,"secret":["no",450,"contents"],"personal":["no",410,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:add_peer#/methods/add_peer/returns/properties/peer/anyOf/0"]},
{"run":0,"category":6,"type":[8,790],"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:add_peer#/methods/add_peer/returns/properties/peer/anyOf/1"]},
{"run":0,"secret":["no",160,"contents"],"personal":["no",120,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:get_device#/methods/get_device/returns"]},
{"run":0,"secret":["no",400,"contents"],"personal":["no",20,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:get_device#/methods/get_device/returns/properties/interface"]},
{"run":0,"secret":["no",540,"contents"],"personal":["no",10,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:get_device#/methods/get_device/returns/properties/interface/anyOf/0"]},
{"run":0,"category":7,"secret":["no",30,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:get_device#/methods/get_device/returns/properties/interface/anyOf/1"]},
{"run":0,"secret":["no",140,"contents"],"personal":["no",180,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:list_peers#/methods/list_peers/returns"]},
{"run":0,"secret":["no",160,"contents"],"personal":["no",210,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:list_peers#/methods/list_peers/returns/properties/peers"]},
{"run":0,"secret":["no",170,"contents"],"personal":["no",190,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:list_peers#/methods/list_peers/returns/properties/peers/items"]},
{"run":0,"secret":["no",50,"contents"],"personal":["no",270,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:remove_peer#/methods/remove_peer/returns"]},
{"run":0,"category":4,"secret":["no",0,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:remove_peer#/methods/remove_peer/returns/properties/changed"]},
{"run":0,"secret":["no",590,"contents"],"personal":["no",10,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:remove_peer#/methods/remove_peer/returns/properties/interface"]},
{"run":0,"secret":["no",100,"contents"],"personal":["no",170,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:remove_peer#/methods/remove_peer/returns/properties/peer"]},
{"run":0,"secret":["no",100,"contents"],"personal":["no",370,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:remove_peer#/methods/remove_peer/returns/properties/peer/anyOf/0"]},
{"run":0,"category":6,"type":[8,780],"secret":["no",10,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:remove_peer#/methods/remove_peer/returns/properties/peer/anyOf/1"]},
{"run":0,"secret":["no",470,"contents"],"personal":["no",50,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:set_config#/methods/set_config/returns"]},
{"run":0,"secret":["no",470,"contents"],"personal":["no",10,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:set_config#/methods/set_config/returns/properties/interface"]},
{"run":0,"secret":["no",140,"contents"],"personal":["no",70,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:set_device#/methods/set_device/returns"]},
{"run":0,"secret":["no",460,"contents"],"personal":["no",10,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:set_device#/methods/set_device/returns/properties/interface"]},
{"run":0,"secret":["no",90,"contents"],"personal":["no",30,"contents"],"restricted":"yes","reasons":[0],"targets":["state#/fields/interfaces"]},
{"run":0,"secret":["no",90,"contents"],"personal":["no",20,"contents"],"restricted":"yes","reasons":[0],"targets":["state#/fields/interfaces/field_type/json_schema"]},
{"run":0,"secret":["no",500,"contents"],"personal":["no",10,"contents"],"restricted":"yes","reasons":[0],"targets":["state#/fields/interfaces/field_type/json_schema/items"]}
]}"####,
    }
}
// End source-owned Jev field context.
