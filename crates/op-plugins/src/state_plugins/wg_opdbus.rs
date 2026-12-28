//! A.N.N.A. Scribe façade over the single decoy WireGuard kernel owner.

use anyhow::Result;
use async_trait::async_trait;
use op_state::{ApplyResult, Checkpoint, PluginCapabilities, StateDiff, StatePlugin};
use op_state_store::{CapabilityDecl, PluginSchema, SideEffect};
use serde::{Deserialize, Serialize};
use simd_json::OwnedValue as Value;
use std::collections::BTreeMap;

use super::plugin_scaffold_helpers::method_decl_from_schemars_with_output;
use super::wireguard::{WireGuardDeviceConfig, WireGuardInterface};

const PLUGIN_NAME: &str = "wg_opdbus";
const PLUGIN_VERSION: &str = "2.0.0";
const PLUGIN_CATEGORY: &str = "network";
const PLUGIN_DESCRIPTION: &str = "A.N.N.A. Scribe identity binding on the decoy WireGuard owner";
const PLUGIN_DISPLAY_NAME: &str = "A.N.N.A. Scribe WireGuard Identity";

pub const ANNA_SCRIBE_PRINCIPAL_ID: &str = "did:op:service:anna-scribe";
pub const ANNA_SCRIBE_PERSONA_ID: &str = "anna-scribe";
pub const ANNA_SCRIBE_EMAIL: &str = "anna.scribe@3tched.com";
pub const ANNA_SCRIBE_PLUGIN_REF: &str = PLUGIN_NAME;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, schemars::JsonSchema)]
pub struct AnnaScribeServicePersona {
    principal_id: String,
    persona_id: String,
    email: String,
    plugin_ref: String,
}

impl Default for AnnaScribeServicePersona {
    fn default() -> Self {
        Self {
            principal_id: ANNA_SCRIBE_PRINCIPAL_ID.into(),
            persona_id: ANNA_SCRIBE_PERSONA_ID.into(),
            email: ANNA_SCRIBE_EMAIL.into(),
            plugin_ref: ANNA_SCRIBE_PLUGIN_REF.into(),
        }
    }
}

impl<'de> Deserialize<'de> for AnnaScribeServicePersona {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct WireIdentity {
            principal_id: String,
            persona_id: String,
            email: String,
            plugin_ref: String,
        }
        let supplied = WireIdentity::deserialize(deserializer)?;
        if supplied.principal_id != ANNA_SCRIBE_PRINCIPAL_ID
            || supplied.persona_id != ANNA_SCRIBE_PERSONA_ID
            || supplied.email != ANNA_SCRIBE_EMAIL
            || supplied.plugin_ref != ANNA_SCRIBE_PLUGIN_REF
        {
            return Err(serde::de::Error::custom(
                "A.N.N.A. Scribe service-persona identity is immutable",
            ));
        }
        Ok(Self::default())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(extend("x-immutable-paths" = ["/service_persona"]))]
pub struct WgOpdbusState {
    #[serde(default)]
    #[schemars(extend("readOnly" = true))]
    pub service_persona: AnnaScribeServicePersona,
    pub interface: Option<WireGuardInterface>,
    #[serde(default)]
    #[schemars(extend("x-opdbus-exact-json-schema" = true))]
    pub addresses: Vec<String>,
    pub mtu: Option<u32>,
    pub admin_up: bool,
}

/// Complete native projection for the shared decoy WireGuard owner.
///
/// Every allowlisted interface has an entry. An absent kernel interface is
/// represented by a default status whose `interface` is `None`, so consumers
/// can distinguish known absence from an omitted sibling.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(
    extend("x-immutable-paths" = ["/service_persona"]),
    extend("x-opdbus-exact-json-schema" = true)
)]
pub struct WgOpdbusAggregateState {
    #[serde(default)]
    #[schemars(extend("readOnly" = true))]
    pub service_persona: AnnaScribeServicePersona,
    #[serde(default)]
    #[schemars(extend("x-opdbus-exact-json-schema" = true))]
    pub interfaces: BTreeMap<String, WgOpdbusState>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateInterfaceInput {
    pub interface_name: String,
    #[serde(default)]
    #[schemars(extend("x-opdbus-exact-json-schema" = true))]
    pub addresses: Vec<String>,
    #[serde(default)]
    pub mtu: Option<u32>,
    #[serde(default)]
    #[schemars(extend("x-opdbus-exact-json-schema" = true))]
    pub device: WireGuardDeviceConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetStatusInput {
    pub interface_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct CreateInterfaceOutput {
    pub status: WgOpdbusState,
}

pub type WgOpdbusStatusOutput = WgOpdbusState;

#[derive(Debug, Clone, Default)]
pub struct WgOpdbusPlugin;
impl WgOpdbusPlugin {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl StatePlugin for WgOpdbusPlugin {
    fn name(&self) -> &str {
        PLUGIN_NAME
    }
    fn version(&self) -> &str {
        PLUGIN_VERSION
    }
    fn schema(&self) -> Option<PluginSchema> {
        Some(wg_opdbus_schema().subsidiary(|capability| matches!(capability, "wg_opdbus.read")))
    }
    async fn calculate_diff(&self, _current: &Value, _desired: &Value) -> Result<StateDiff> {
        anyhow::bail!("wg_opdbus is owned by the authenticated decoy D-Bus service")
    }
    async fn apply_state(&self, _diff: &StateDiff) -> Result<ApplyResult> {
        anyhow::bail!("wg_opdbus is owned by the authenticated decoy D-Bus service")
    }
    async fn verify_state(&self, _desired: &Value) -> Result<bool> {
        anyhow::bail!("wg_opdbus verification requires decoy kernel readback")
    }
    async fn create_checkpoint(&self) -> Result<Checkpoint> {
        anyhow::bail!("wg_opdbus checkpointing is not supported")
    }
    async fn rollback(&self, _checkpoint: &Checkpoint) -> Result<()> {
        anyhow::bail!("wg_opdbus rollback is not supported")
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

pub(crate) fn wg_opdbus_schema() -> PluginSchema {
    let root = serde_json::to_value(schemars::schema_for!(WgOpdbusAggregateState))
        .expect("schema serializes");
    let mut schema = super::schemars_adapter::plugin_schema_from_json(
        PLUGIN_NAME,
        PLUGIN_VERSION,
        PLUGIN_DESCRIPTION,
        &root,
    );
    schema.category = PLUGIN_CATEGORY.into();
    schema.display_name = Some(PLUGIN_DISPLAY_NAME.into());
    schema.dependencies.push("wireguard".into());
    schema.methods.insert(
        "create_interface".into(),
        method_decl_from_schemars_with_output::<CreateInterfaceInput, CreateInterfaceOutput>(
            "create_interface",
            SideEffect::Mutation,
            false,
            "wg_opdbus.invoke",
            "mut.network.wg-opdbus.interface.create@v2",
        ),
    );
    schema.methods.insert(
        "get_status".into(),
        method_decl_from_schemars_with_output::<GetStatusInput, WgOpdbusStatusOutput>(
            "get_status",
            SideEffect::Read,
            true,
            "wg_opdbus.read",
            "obs.network.wg-opdbus.status.get@v2",
        ),
    );
    schema.example = Some({
        let mut bytes =
            serde_json::to_vec(&WgOpdbusAggregateState::default()).expect("default serializes");
        simd_json::to_owned_value(&mut bytes).expect("default is JSON")
    });
    schema.capabilities.insert(
        "wg_opdbus.invoke".into(),
        CapabilityDecl {
            id: "wg_opdbus.invoke".into(),
            description: "Grants: create_interface.".into(),
        },
    );
    schema.capabilities.insert(
        "wg_opdbus.read".into(),
        CapabilityDecl {
            id: "wg_opdbus.read".into(),
            description: "Grants: get_status.".into(),
        },
    );
    schema
}

inventory::submit! { crate::default_registry::PluginReg::new(PLUGIN_NAME, |_ctx| std::sync::Arc::new(WgOpdbusPlugin::new())) }

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn canonical_service_persona_is_immutable() {
        let identity = serde_json::to_value(AnnaScribeServicePersona::default()).unwrap();
        assert_eq!(identity["principal_id"], ANNA_SCRIBE_PRINCIPAL_ID);
        let mut changed = identity;
        changed["email"] = serde_json::json!("caller@example.invalid");
        assert!(serde_json::from_value::<AnnaScribeServicePersona>(changed).is_err());
    }
    #[test]
    fn retired_netmaker_and_config_path_fields_are_absent() {
        let schema = wg_opdbus_schema();
        let input = serde_json::to_value(&schema.methods["create_interface"].args).unwrap();
        let text = input.to_string();
        assert!(!text.contains("netmaker"));
        assert!(!text.contains("config_path"));
        assert_eq!(schema.immutable_paths, vec!["/service_persona"]);
    }

    #[test]
    fn state_schema_is_an_exact_aggregate_while_method_outputs_remain_per_interface() {
        let schema = wg_opdbus_schema();
        let interfaces = serde_json::to_value(&schema.fields["interfaces"]).unwrap();
        assert!(
            interfaces
                .to_string()
                .contains("x-opdbus-exact-json-schema")
        );

        let output = serde_json::to_value(&schema.methods["get_status"].returns).unwrap();
        assert!(output.to_string().contains("interface"));
        assert!(!output.to_string().contains("interfaces"));
    }
}

// Source-owned Jev field context. Candidate classifications require review.
inventory::submit! {
    op_blob::field_context::PluginFieldContexts {
        plugin_id: "wg_opdbus",
        contract_sha256: "3df89134b11bdd16a3c46e0929ff47672374b43f654a98d6c3f19761aa213c1d",
        annotations_json: r####"{"version":2,"runs":[{"model":"jev-1.16.0","questions_sha256":"0a5160d4589820c736adc0a1d03bdc002aac6628ec8160ae26670c6a4ffa90a4","date":"2026-12-28","skill_sha256":"90ac7564176c66665ba7f279f1f29cb7f7c6940b7ce9f561eea10c66e3082520"}],"categories":["enumerations_sets_choice","networking_infrastructure_systems","security_secrets_cryptography","temporal_date_time","identifiers_references","geospatial_physical_measurement","coding_vcs_software_architecture","contact_identity","quantities"],"types":["port","private_key","cidr","duration","password","public_key","name","measurement","email","plugin_ref","ipc_interface","timestamp","record_ref"],"restricted_reasons":["network","secret","personal"],"labels":[
{"run":0,"secret":["yes",630,"contents"],"personal":["no",30,"contents"],"restricted":"yes","reasons":[0,1],"targets":["method_input:create_interface#/methods/create_interface/args"]},
{"run":0,"secret":["yes",750,"contents"],"personal":["no",20,"contents"],"restricted":"yes","reasons":[0,1],"targets":["method_input:create_interface#/methods/create_interface/args/$defs/WireGuardDeviceConfig"]},
{"run":0,"secret":["no",240,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_input:create_interface#/methods/create_interface/args/$defs/WireGuardDeviceConfig/additionalProperties"]},
{"run":0,"category":0,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:create_interface#/methods/create_interface/args/$defs/WireGuardDeviceConfig/properties/fwmark"]},
{"run":0,"category":1,"type":[0,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:create_interface#/methods/create_interface/args/$defs/WireGuardDeviceConfig/properties/listen_port"]},
{"run":0,"secret":["yes",510,"contents"],"personal":["no",80,"contents"],"restricted":"yes","reasons":[0,1],"targets":["method_input:create_interface#/methods/create_interface/args/$defs/WireGuardDeviceConfig/properties/peers"]},
{"run":0,"secret":["yes",700,"contents"],"personal":["no",100,"contents"],"restricted":"yes","reasons":[0,1],"targets":["method_input:create_interface#/methods/create_interface/args/$defs/WireGuardDeviceConfig/properties/peers/items"]},
{"run":0,"category":2,"type":[1,1000],"secret":["yes",1000,"panel"],"personal":["no",50,"panel"],"restricted":"yes","reasons":[1],"targets":["method_input:create_interface#/methods/create_interface/args/$defs/WireGuardDeviceConfig/properties/private_key"]},
{"run":0,"secret":["yes",470,"contents"],"personal":["no",80,"contents"],"restricted":"yes","reasons":[0,1],"targets":["method_input:create_interface#/methods/create_interface/args/$defs/WireGuardPeerConfig"]},
{"run":0,"secret":["no",180,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_input:create_interface#/methods/create_interface/args/$defs/WireGuardPeerConfig/additionalProperties"]},
{"run":0,"category":1,"type":[2,980],"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:create_interface#/methods/create_interface/args/$defs/WireGuardPeerConfig/properties/allowed_ips"]},
{"run":0,"category":1,"type":[2,980],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"yes","reasons":[0],"targets":["method_input:create_interface#/methods/create_interface/args/$defs/WireGuardPeerConfig/properties/allowed_ips/items"]},
{"run":0,"category":1,"type":[0,790],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:create_interface#/methods/create_interface/args/$defs/WireGuardPeerConfig/properties/endpoint"]},
{"run":0,"category":3,"type":[3,950],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:create_interface#/methods/create_interface/args/$defs/WireGuardPeerConfig/properties/persistent_keepalive"]},
{"run":0,"category":2,"type":[4,740],"secret":["yes",930,"panel"],"personal":["no",30,"panel"],"restricted":"yes","reasons":[1],"targets":["method_input:create_interface#/methods/create_interface/args/$defs/WireGuardPeerConfig/properties/preshared_key"]},
{"run":0,"category":1,"type":[5,1000],"secret":["no",10,"model"],"personal":["no",160,"model"],"restricted":"no","targets":["method_input:create_interface#/methods/create_interface/args/$defs/WireGuardPeerConfig/properties/public_key"]},
{"run":0,"secret":["no",230,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_input:create_interface#/methods/create_interface/args/additionalProperties"]},
{"run":0,"category":1,"type":[2,760],"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:create_interface#/methods/create_interface/args/properties/addresses"]},
{"run":0,"category":1,"type":[2,860],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"yes","reasons":[0],"targets":["method_input:create_interface#/methods/create_interface/args/properties/addresses/items"]},
{"run":0,"secret":["yes",360,"contents"],"personal":["no",10,"contents"],"restricted":"yes","reasons":[0,1],"targets":["method_input:create_interface#/methods/create_interface/args/properties/device"]},
{"run":0,"category":4,"type":[6,750],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:create_interface#/methods/create_interface/args/properties/interface_name"]},
{"run":0,"category":5,"type":[7,850],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:create_interface#/methods/create_interface/args/properties/mtu"]},
{"run":0,"secret":["no",50,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_input:get_status#/methods/get_status/args"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_input:get_status#/methods/get_status/args/additionalProperties"]},
{"run":0,"category":6,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:get_status#/methods/get_status/args/properties/interface_name"]},
{"run":0,"secret":["no",380,"contents"],"personal":["yes",20,"contents"],"restricted":"yes","reasons":[0,2],"targets":["method_result:create_interface#/methods/create_interface/returns"]},
{"run":0,"secret":["no",30,"contents"],"personal":["yes",370,"contents"],"restricted":"yes","reasons":[2],"targets":["method_result:create_interface#/methods/create_interface/returns/$defs/AnnaScribeServicePersona","method_result:get_status#/methods/get_status/returns/$defs/AnnaScribeServicePersona","state#/fields/interfaces/field_type/json_schema/$defs/AnnaScribeServicePersona"]},
{"run":0,"category":7,"type":[8,1000],"secret":["no",40,"panel"],"personal":["yes",910,"panel"],"restricted":"yes","reasons":[2],"targets":["method_result:create_interface#/methods/create_interface/returns/$defs/AnnaScribeServicePersona/properties/email","method_result:get_status#/methods/get_status/returns/$defs/AnnaScribeServicePersona/properties/email","state#/fields/interfaces/field_type/json_schema/$defs/AnnaScribeServicePersona/properties/email"]},
{"run":0,"category":4,"secret":["no",20,"panel"],"personal":["no",660,"panel"],"restricted":"no","targets":["method_result:create_interface#/methods/create_interface/returns/$defs/AnnaScribeServicePersona/properties/persona_id","method_result:get_status#/methods/get_status/returns/$defs/AnnaScribeServicePersona/properties/persona_id","state#/fields/interfaces/field_type/json_schema/$defs/AnnaScribeServicePersona/properties/persona_id"]},
{"run":0,"category":4,"type":[9,1000],"secret":["no",10,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_result:create_interface#/methods/create_interface/returns/$defs/AnnaScribeServicePersona/properties/plugin_ref","method_result:get_status#/methods/get_status/returns/$defs/AnnaScribeServicePersona/properties/plugin_ref","state#/fields/interfaces/field_type/json_schema/$defs/AnnaScribeServicePersona/properties/plugin_ref"]},
{"run":0,"category":4,"secret":["no",30,"panel"],"personal":["yes",690,"owner"],"restricted":"yes","reasons":[2],"targets":["method_result:create_interface#/methods/create_interface/returns/$defs/AnnaScribeServicePersona/properties/principal_id","method_result:get_status#/methods/get_status/returns/$defs/AnnaScribeServicePersona/properties/principal_id","state#/fields/interfaces/field_type/json_schema/$defs/AnnaScribeServicePersona/properties/principal_id"]},
{"run":0,"secret":["no",140,"contents"],"personal":["yes",20,"contents"],"restricted":"yes","reasons":[0,2],"targets":["method_result:create_interface#/methods/create_interface/returns/$defs/WgOpdbusState","state#/fields/interfaces/field_type/json_schema/$defs/WgOpdbusState"]},
{"run":0,"secret":["no",90,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:create_interface#/methods/create_interface/returns/$defs/WgOpdbusState/additionalProperties","state#/fields/interfaces/field_type/json_schema/$defs/WgOpdbusState/additionalProperties"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:create_interface#/methods/create_interface/returns/$defs/WgOpdbusState/properties/addresses","state#/fields/interfaces/field_type/json_schema/$defs/WgOpdbusState/properties/addresses"]},
{"run":0,"category":1,"secret":["no",20,"model"],"personal":["no",30,"model"],"restricted":"unresolved","targets":["method_result:create_interface#/methods/create_interface/returns/$defs/WgOpdbusState/properties/addresses/items","state#/fields/interfaces/field_type/json_schema/$defs/WgOpdbusState/properties/addresses/items"]},
{"run":0,"category":0,"secret":["no",0,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:create_interface#/methods/create_interface/returns/$defs/WgOpdbusState/properties/admin_up","state#/fields/interfaces/field_type/json_schema/$defs/WgOpdbusState/properties/admin_up"]},
{"run":0,"category":6,"type":[10,730],"secret":["no",110,"contents"],"personal":["no",20,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:create_interface#/methods/create_interface/returns/$defs/WgOpdbusState/properties/interface","state#/fields/interfaces/field_type/json_schema/$defs/WgOpdbusState/properties/interface"]},
{"run":0,"secret":["no",370,"contents"],"personal":["no",10,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:create_interface#/methods/create_interface/returns/$defs/WgOpdbusState/properties/interface/anyOf/0","state#/fields/interfaces/field_type/json_schema/$defs/WgOpdbusState/properties/interface/anyOf/0"]},
{"run":0,"category":6,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:create_interface#/methods/create_interface/returns/$defs/WgOpdbusState/properties/interface/anyOf/1","state#/fields/interfaces/field_type/json_schema/$defs/WgOpdbusState/properties/interface/anyOf/1"]},
{"run":0,"category":5,"type":[7,880],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:create_interface#/methods/create_interface/returns/$defs/WgOpdbusState/properties/mtu","state#/fields/interfaces/field_type/json_schema/$defs/WgOpdbusState/properties/mtu"]},
{"run":0,"secret":["no",30,"contents"],"personal":["yes",380,"contents"],"restricted":"yes","reasons":[2],"targets":["method_result:create_interface#/methods/create_interface/returns/$defs/WgOpdbusState/properties/service_persona","state#/fields/interfaces/field_type/json_schema/$defs/WgOpdbusState/properties/service_persona"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:create_interface#/methods/create_interface/returns/$defs/WireGuardInterface","method_result:get_status#/methods/get_status/returns/$defs/WireGuardInterface","state#/fields/interfaces/field_type/json_schema/$defs/WireGuardInterface"]},
{"run":0,"secret":["no",160,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_result:create_interface#/methods/create_interface/returns/$defs/WireGuardInterface/additionalProperties","method_result:get_status#/methods/get_status/returns/$defs/WireGuardInterface/additionalProperties","state#/fields/interfaces/field_type/json_schema/$defs/WireGuardInterface/additionalProperties"]},
{"run":0,"category":0,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:create_interface#/methods/create_interface/returns/$defs/WireGuardInterface/properties/fwmark","method_result:get_status#/methods/get_status/returns/$defs/WireGuardInterface/properties/fwmark","state#/fields/interfaces/field_type/json_schema/$defs/WireGuardInterface/properties/fwmark"]},
{"run":0,"category":1,"type":[0,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:create_interface#/methods/create_interface/returns/$defs/WireGuardInterface/properties/listen_port","method_result:get_status#/methods/get_status/returns/$defs/WireGuardInterface/properties/listen_port","state#/fields/interfaces/field_type/json_schema/$defs/WireGuardInterface/properties/listen_port"]},
{"run":0,"category":4,"type":[6,970],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:create_interface#/methods/create_interface/returns/$defs/WireGuardInterface/properties/name","method_result:get_status#/methods/get_status/returns/$defs/WireGuardInterface/properties/name","state#/fields/interfaces/field_type/json_schema/$defs/WireGuardInterface/properties/name"]},
{"run":0,"secret":["no",420,"contents"],"personal":["no",130,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:create_interface#/methods/create_interface/returns/$defs/WireGuardInterface/properties/peers","method_result:get_status#/methods/get_status/returns/$defs/WireGuardInterface/properties/peers","state#/fields/interfaces/field_type/json_schema/$defs/WireGuardInterface/properties/peers"]},
{"run":0,"secret":["no",450,"contents"],"personal":["no",100,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:create_interface#/methods/create_interface/returns/$defs/WireGuardInterface/properties/peers/items","method_result:get_status#/methods/get_status/returns/$defs/WireGuardInterface/properties/peers/items","state#/fields/interfaces/field_type/json_schema/$defs/WireGuardInterface/properties/peers/items"]},
{"run":0,"category":1,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",40,"model"],"restricted":"no","targets":["method_result:create_interface#/methods/create_interface/returns/$defs/WireGuardInterface/properties/public_key","method_result:get_status#/methods/get_status/returns/$defs/WireGuardInterface/properties/public_key","state#/fields/interfaces/field_type/json_schema/$defs/WireGuardInterface/properties/public_key"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",160,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:create_interface#/methods/create_interface/returns/$defs/WireGuardPeer","method_result:get_status#/methods/get_status/returns/$defs/WireGuardPeer","state#/fields/interfaces/field_type/json_schema/$defs/WireGuardPeer"]},
{"run":0,"secret":["no",110,"schema"],"personal":["no",60,"schema"],"restricted":"no","targets":["method_result:create_interface#/methods/create_interface/returns/$defs/WireGuardPeer/additionalProperties","method_result:get_status#/methods/get_status/returns/$defs/WireGuardPeer/additionalProperties","state#/fields/interfaces/field_type/json_schema/$defs/WireGuardPeer/additionalProperties"]},
{"run":0,"category":1,"type":[2,970],"secret":["no",10,"contents"],"personal":["no",40,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:create_interface#/methods/create_interface/returns/$defs/WireGuardPeer/properties/allowed_ips","method_result:get_status#/methods/get_status/returns/$defs/WireGuardPeer/properties/allowed_ips","state#/fields/interfaces/field_type/json_schema/$defs/WireGuardPeer/properties/allowed_ips"]},
{"run":0,"category":1,"type":[2,980],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"yes","reasons":[0],"targets":["method_result:create_interface#/methods/create_interface/returns/$defs/WireGuardPeer/properties/allowed_ips/items","method_result:get_status#/methods/get_status/returns/$defs/WireGuardPeer/properties/allowed_ips/items","state#/fields/interfaces/field_type/json_schema/$defs/WireGuardPeer/properties/allowed_ips/items"]},
{"run":0,"category":1,"type":[0,840],"secret":["no",10,"model"],"personal":["no",50,"model"],"restricted":"no","targets":["method_result:create_interface#/methods/create_interface/returns/$defs/WireGuardPeer/properties/endpoint","method_result:get_status#/methods/get_status/returns/$defs/WireGuardPeer/properties/endpoint","state#/fields/interfaces/field_type/json_schema/$defs/WireGuardPeer/properties/endpoint"]},
{"run":0,"category":3,"type":[11,1000],"secret":["no",0,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:create_interface#/methods/create_interface/returns/$defs/WireGuardPeer/properties/latest_handshake_unix","method_result:get_status#/methods/get_status/returns/$defs/WireGuardPeer/properties/latest_handshake_unix","state#/fields/interfaces/field_type/json_schema/$defs/WireGuardPeer/properties/latest_handshake_unix"]},
{"run":0,"category":3,"type":[3,910],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:create_interface#/methods/create_interface/returns/$defs/WireGuardPeer/properties/persistent_keepalive","method_result:get_status#/methods/get_status/returns/$defs/WireGuardPeer/properties/persistent_keepalive","state#/fields/interfaces/field_type/json_schema/$defs/WireGuardPeer/properties/persistent_keepalive"]},
{"run":0,"category":1,"type":[5,1000],"secret":["no",10,"model"],"personal":["no",240,"model"],"restricted":"unresolved","targets":["method_result:create_interface#/methods/create_interface/returns/$defs/WireGuardPeer/properties/public_key","method_result:get_status#/methods/get_status/returns/$defs/WireGuardPeer/properties/public_key","state#/fields/interfaces/field_type/json_schema/$defs/WireGuardPeer/properties/public_key"]},
{"run":0,"category":5,"secret":["no",0,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:create_interface#/methods/create_interface/returns/$defs/WireGuardPeer/properties/rx_bytes","method_result:get_status#/methods/get_status/returns/$defs/WireGuardPeer/properties/rx_bytes","state#/fields/interfaces/field_type/json_schema/$defs/WireGuardPeer/properties/rx_bytes"]},
{"run":0,"category":8,"secret":["no",0,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_result:create_interface#/methods/create_interface/returns/$defs/WireGuardPeer/properties/tx_bytes","method_result:get_status#/methods/get_status/returns/$defs/WireGuardPeer/properties/tx_bytes","state#/fields/interfaces/field_type/json_schema/$defs/WireGuardPeer/properties/tx_bytes"]},
{"run":0,"secret":["no",10,"contents"],"personal":["yes",0,"contents"],"restricted":"yes","reasons":[0,2],"targets":["method_result:create_interface#/methods/create_interface/returns/properties/status"]},
{"run":0,"secret":["no",100,"contents"],"personal":["yes",60,"contents"],"restricted":"yes","reasons":[0,2],"targets":["method_result:get_status#/methods/get_status/returns"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:get_status#/methods/get_status/returns/additionalProperties"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:get_status#/methods/get_status/returns/properties/addresses"]},
{"run":0,"category":1,"secret":["no",30,"model"],"personal":["no",100,"model"],"restricted":"unresolved","targets":["method_result:get_status#/methods/get_status/returns/properties/addresses/items"]},
{"run":0,"category":0,"secret":["no",0,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:get_status#/methods/get_status/returns/properties/admin_up"]},
{"run":0,"category":6,"secret":["no",30,"contents"],"personal":["no",20,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:get_status#/methods/get_status/returns/properties/interface"]},
{"run":0,"secret":["no",190,"contents"],"personal":["no",10,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:get_status#/methods/get_status/returns/properties/interface/anyOf/0"]},
{"run":0,"category":6,"secret":["no",20,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:get_status#/methods/get_status/returns/properties/interface/anyOf/1"]},
{"run":0,"category":5,"type":[7,830],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_status#/methods/get_status/returns/properties/mtu"]},
{"run":0,"secret":["no",30,"contents"],"personal":["yes",350,"contents"],"restricted":"yes","reasons":[2],"targets":["method_result:get_status#/methods/get_status/returns/properties/service_persona"]},
{"run":0,"secret":["no",90,"contents"],"personal":["yes",20,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/interfaces"]},
{"run":0,"secret":["no",30,"contents"],"personal":["yes",10,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/interfaces/field_type/json_schema"]},
{"run":0,"secret":["no",190,"contents"],"personal":["yes",30,"contents"],"restricted":"yes","reasons":[0,2],"targets":["state#/fields/interfaces/field_type/json_schema/additionalProperties"]},
{"run":0,"secret":["no",40,"contents"],"personal":["yes",150,"contents"],"restricted":"yes","reasons":[2],"targets":["state#/fields/service_persona"]},
{"run":0,"category":7,"type":[8,1000],"secret":["no",40,"panel"],"personal":["yes",830,"panel"],"restricted":"yes","reasons":[2],"targets":["state#/fields/service_persona/field_type/object/email"]},
{"run":0,"category":4,"type":[12,820],"secret":["no",20,"panel"],"personal":["no",620,"panel"],"restricted":"no","targets":["state#/fields/service_persona/field_type/object/persona_id"]},
{"run":0,"category":4,"type":[9,1000],"secret":["no",10,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["state#/fields/service_persona/field_type/object/plugin_ref"]},
{"run":0,"category":4,"secret":["no",50,"panel"],"personal":["yes",520,"owner"],"restricted":"yes","reasons":[2],"targets":["state#/fields/service_persona/field_type/object/principal_id"]}
]}"####,
    }
}
// End source-owned Jev field context.
