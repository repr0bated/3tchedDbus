//! Decoy-side Cloudflare WARP account and WireGuard profile contract.
use super::plugin_scaffold_helpers::{EmptyInput, method_decl_from_schemars_with_output};
use anyhow::Result;
use async_trait::async_trait;
use op_state::{ApplyResult, Checkpoint, PluginCapabilities, StateDiff, StatePlugin};
use op_state_store::{PluginSchema, SideEffect};
use serde::{Deserialize, Serialize};
use simd_json::OwnedValue as Value;

pub use super::decoy_network::wgcf_owner as owner;
use super::wireguard::WireGuardState;

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WgcfConfig {
    #[serde(default = "default_interface")]
    pub interface: String,
}
fn default_interface() -> String {
    "wgcf".into()
}
impl Default for WgcfConfig {
    fn default() -> Self {
        Self {
            interface: default_interface(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct WgcfAccountView {
    pub id: String,
    pub account_type: String,
    pub role: String,
    pub warp_plus: bool,
    pub quota: f64,
    pub premium_data: f64,
    pub referral_count: f64,
    pub referral_renewal_countdown: f64,
    pub created: String,
    pub updated: String,
}
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WgcfDeviceView {
    pub id: String,
    pub enabled: bool,
    pub name: Option<String>,
    pub model: Option<String>,
    #[serde(rename = "type")]
    pub device_type: String,
    pub created: String,
    pub updated: String,
    pub warp_enabled: bool,
    pub public_key: String,
}
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WgcfProfileView {
    pub profile_id: String,
    pub interface: String,
    pub addresses: Vec<String>,
    /// Resolver values retained in the portable profile. `apply_config`
    /// applies only WireGuard device/link state and does not alter DNS.
    pub dns: Vec<String>,
    pub peer_public_key: String,
    pub endpoint: String,
    pub mtu: Option<u32>,
}
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WgcfStatusOutput {
    pub revision: u64,
    pub account: WgcfAccountView,
    pub device: WgcfDeviceView,
    pub active_profile: Option<WgcfProfileView>,
    /// Complete sanitized shared WireGuard-owner state when observed.
    #[schemars(extend("x-opdbus-exact-json-schema" = true))]
    pub kernel: Option<WireGuardState>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RegisterInput {
    pub accept_tos: bool,
    pub device_model: String,
}
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateInput {
    #[schemars(extend("x-secret" = true))]
    pub license: Option<String>,
    pub device_name: Option<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SetEndpointInput {
    pub endpoint: String,
}
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GenerateConfigInput {
    #[serde(default = "default_interface")]
    pub interface: String,
    #[serde(default)]
    pub dns: Vec<String>,
    pub mtu: Option<u32>,
}
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GenerateConfigOutput {
    pub revision: u64,
    pub profile: WgcfProfileView,
}
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ApplyConfigInput {
    pub profile_id: String,
}
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ApplyConfigOutput {
    pub revision: u64,
    /// The retained profile reference; DNS is descriptive and is not part of
    /// the kernel application receipt.
    pub profile: WgcfProfileView,
    /// Sanitized WireGuard kernel readback after device/link application.
    #[schemars(extend("x-opdbus-exact-json-schema" = true))]
    pub kernel: WireGuardState,
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RefreshKind {
    Account,
    Device,
    All,
}
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RefreshInput {
    pub kind: RefreshKind,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(extend("x-oscal-subid"="sch.software.plugin.wgcf.schema@v2"))]
pub struct WgcfState {
    #[serde(default)]
    pub config: WgcfConfig,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<WgcfStatusOutput>,
    #[serde(default)]
    pub profiles: Vec<WgcfProfileView>,
}

pub struct WgcfPlugin {
    _config: WgcfConfig,
}
impl WgcfPlugin {
    pub fn new(config: WgcfConfig) -> Self {
        Self { _config: config }
    }
    pub(crate) fn current_state() -> WgcfState {
        WgcfState::default()
    }
}
#[async_trait]
impl StatePlugin for WgcfPlugin {
    fn name(&self) -> &'static str {
        "wgcf"
    }
    fn version(&self) -> &str {
        "2.0.0"
    }
    fn schema(&self) -> Option<PluginSchema> {
        let mut s = wgcf_schema();
        super::common::oscal::ensure_category_metadata_fields(&mut s);
        Some(s.subsidiary(|capability| matches!(capability, "wgcf.read")))
    }
    fn capabilities(&self) -> PluginCapabilities {
        PluginCapabilities {
            supports_rollback: false,
            supports_checkpoints: false,
            supports_verification: false,
            atomic_operations: false,
        }
    }
    async fn calculate_diff(&self, _: &Value, _: &Value) -> Result<StateDiff> {
        anyhow::bail!("wgcf uses admitted native methods")
    }
    async fn apply_state(&self, _: &StateDiff) -> Result<ApplyResult> {
        anyhow::bail!("wgcf uses admitted native methods")
    }
    async fn verify_state(&self, _: &Value) -> Result<bool> {
        anyhow::bail!("wgcf uses admitted native methods")
    }
    async fn create_checkpoint(&self) -> Result<Checkpoint> {
        anyhow::bail!("wgcf does not support checkpoints")
    }
    async fn rollback(&self, _: &Checkpoint) -> Result<()> {
        anyhow::bail!("wgcf does not support rollback")
    }
}

pub(crate) fn wgcf_schema() -> PluginSchema {
    let root = serde_json::to_value(schemars::schema_for!(WgcfState)).unwrap();
    let mut schema = super::schemars_adapter::plugin_schema_from_json(
        "wgcf",
        "2.0.0",
        "Decoy-owned Cloudflare WARP account and kernel-applied WireGuard profiles; generated DNS values are retained but not installed",
        &root,
    );
    super::schemars_adapter::apply_state_defaults(
        &mut schema,
        &simd_json::serde::to_owned_value(WgcfState::default()).unwrap(),
    );
    macro_rules! m {
        ($id:literal,$i:ty,$o:ty,$e:ident,$cap:literal,$sub:literal) => {
            schema.methods.insert(
                $id.into(),
                method_decl_from_schemars_with_output::<$i, $o>(
                    $id,
                    SideEffect::$e,
                    matches!(SideEffect::$e, SideEffect::Read),
                    $cap,
                    $sub,
                ),
            );
        };
    }
    m!(
        "register",
        RegisterInput,
        WgcfStatusOutput,
        Mutation,
        "wgcf.register",
        "mut.software.plugin.wgcf.register@v2"
    );
    m!(
        "update",
        UpdateInput,
        WgcfStatusOutput,
        Mutation,
        "wgcf.write",
        "mut.software.plugin.wgcf.update@v2"
    );
    m!(
        "status",
        EmptyInput,
        WgcfStatusOutput,
        Read,
        "wgcf.read",
        "obs.software.plugin.wgcf.status@v2"
    );
    m!(
        "rotate_keys",
        EmptyInput,
        WgcfStatusOutput,
        Mutation,
        "wgcf.write",
        "mut.software.plugin.wgcf.keys.rotate@v2"
    );
    m!(
        "set_endpoint",
        SetEndpointInput,
        GenerateConfigOutput,
        Mutation,
        "wgcf.write",
        "mut.software.plugin.wgcf.endpoint.set@v2"
    );
    m!(
        "generate_config",
        GenerateConfigInput,
        GenerateConfigOutput,
        Mutation,
        "wgcf.write",
        "mut.software.plugin.wgcf.config.generate@v2"
    );
    m!(
        "apply_config",
        ApplyConfigInput,
        ApplyConfigOutput,
        Mutation,
        "wgcf.write",
        "mut.software.plugin.wgcf.config.apply@v2"
    );
    m!(
        "refresh",
        RefreshInput,
        WgcfStatusOutput,
        Mutation,
        "wgcf.write",
        "mut.software.plugin.wgcf.refresh@v2"
    );
    for (id, methods) in [
        ("wgcf.read", "status"),
        ("wgcf.register", "register"),
        (
            "wgcf.write",
            "update, rotate_keys, set_endpoint, generate_config, apply_config, refresh",
        ),
    ] {
        schema.capabilities.insert(
            id.into(),
            op_state_store::CapabilityDecl {
                id: id.into(),
                description: format!("Grants: {methods}."),
            },
        );
    }
    schema
}

#[cfg(test)]
mod tests {
    use super::*;
    use op_state::StatePlugin;
    #[test]
    fn eight_typed_methods_never_project_secrets() {
        let s = WgcfPlugin::new(WgcfConfig::default()).schema().unwrap();
        assert_eq!(s.version, "2.0.0");
        assert_eq!(s.methods.len(), 8);
        let j = serde_json::to_string(&s).unwrap();
        assert!(!j.contains("private_key"));
        assert!(!j.contains("access_token"));
        assert!(j.contains("accept_tos"));
    }
}
inventory::submit! {crate::default_registry::PluginReg::new("wgcf",|_ctx|std::sync::Arc::new(WgcfPlugin::new(WgcfConfig::default())))}

// Source-owned Jev field context. Candidate classifications require review.
inventory::submit! {
    op_blob::field_context::PluginFieldContexts {
        plugin_id: "wgcf",
        contract_sha256: "a93dd2555a22bb7336b37687e2809e0eca3ad485d82636f71f2ae1a0af34e09c",
        annotations_json: r####"{"version":2,"runs":[{"model":"jev-1.16.0","questions_sha256":"0a5160d4589820c736adc0a1d03bdc002aac6628ec8160ae26670c6a4ffa90a4","date":"2026-12-28","skill_sha256":"90ac7564176c66665ba7f279f1f29cb7f7c6940b7ce9f561eea10c66e3082520"}],"categories":["identifiers_references","networking_infrastructure_systems","geospatial_physical_measurement","enumerations_sets_choice","compliance_privacy_grc","devops_cloud_sre","coding_vcs_software_architecture","temporal_date_time","quantities"],"types":["record_ref","hostname","measurement","enum","name","spdx_license","ip_address","public_key","port","cidr","timestamp","duration","version","count","feature_flag"],"restricted_reasons":["network","personal"],"labels":[
{"run":0,"secret":["unresolved",750,"contents"],"personal":["unresolved",100,"contents"],"restricted":"unresolved","targets":["method_input:apply_config#/methods/apply_config/args"]},
{"run":0,"secret":["no",220,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_input:apply_config#/methods/apply_config/args/additionalProperties"]},
{"run":0,"category":0,"type":[0,820],"secret":["no",30,"model"],"personal":["no",60,"model"],"restricted":"no","targets":["method_input:apply_config#/methods/apply_config/args/properties/profile_id"]},
{"run":0,"secret":["no",410,"contents"],"personal":["no",100,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:generate_config#/methods/generate_config/args"]},
{"run":0,"secret":["no",120,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_input:generate_config#/methods/generate_config/args/additionalProperties"]},
{"run":0,"category":1,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:generate_config#/methods/generate_config/args/properties/dns"]},
{"run":0,"category":1,"type":[1,810],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"yes","reasons":[0],"targets":["method_input:generate_config#/methods/generate_config/args/properties/dns/items"]},
{"run":0,"category":0,"secret":["no",330,"panel"],"personal":["no",10,"panel"],"restricted":"no","targets":["method_input:generate_config#/methods/generate_config/args/properties/interface"]},
{"run":0,"category":2,"type":[2,870],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:generate_config#/methods/generate_config/args/properties/mtu"]},
{"run":0,"secret":["unresolved",510,"contents"],"personal":["unresolved",80,"contents"],"restricted":"unresolved","targets":["method_input:refresh#/methods/refresh/args"]},
{"run":0,"category":3,"type":[3,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:refresh#/methods/refresh/args/$defs/RefreshKind"]},
{"run":0,"secret":["no",90,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_input:refresh#/methods/refresh/args/additionalProperties"]},
{"run":0,"category":3,"type":[3,1000],"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:refresh#/methods/refresh/args/properties/kind"]},
{"run":0,"secret":["unresolved",350,"contents"],"personal":["unresolved",110,"contents"],"restricted":"unresolved","targets":["method_input:register#/methods/register/args"]},
{"run":0,"secret":["no",190,"schema"],"personal":["no",50,"schema"],"restricted":"no","targets":["method_input:register#/methods/register/args/additionalProperties"]},
{"run":0,"category":4,"secret":["no",0,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_input:register#/methods/register/args/properties/accept_tos"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:register#/methods/register/args/properties/device_model"]},
{"run":0,"secret":["no",550,"panel"],"personal":["no",40,"panel"],"restricted":"unresolved","targets":["method_input:rotate_keys#/methods/rotate_keys/args"]},
{"run":0,"secret":["unresolved",150,"contents"],"personal":["unresolved",30,"contents"],"restricted":"unresolved","targets":["method_input:set_endpoint#/methods/set_endpoint/args"]},
{"run":0,"secret":["no",110,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_input:set_endpoint#/methods/set_endpoint/args/additionalProperties"]},
{"run":0,"category":5,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["method_input:set_endpoint#/methods/set_endpoint/args/properties/endpoint"]},
{"run":0,"secret":["no",130,"panel"],"personal":["no",60,"panel"],"restricted":"unresolved","targets":["method_input:status#/methods/status/args"]},
{"run":0,"secret":["unresolved",480,"contents"],"personal":["unresolved",100,"contents"],"restricted":"unresolved","targets":["method_input:update#/methods/update/args"]},
{"run":0,"secret":["no",230,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_input:update#/methods/update/args/additionalProperties"]},
{"run":0,"category":0,"type":[4,950],"secret":["no",10,"model"],"personal":["no",60,"model"],"restricted":"no","targets":["method_input:update#/methods/update/args/properties/device_name"]},
{"run":0,"category":6,"type":[5,710],"secret":["no",30,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_input:update#/methods/update/args/properties/license"]},
{"run":0,"secret":["no",720,"contents"],"personal":["no",50,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:apply_config#/methods/apply_config/returns"]},
{"run":0,"secret":["no",280,"contents"],"personal":["no",50,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:apply_config#/methods/apply_config/returns/$defs/WgcfProfileView","method_result:generate_config#/methods/generate_config/returns/$defs/WgcfProfileView","method_result:refresh#/methods/refresh/returns/$defs/WgcfProfileView","method_result:register#/methods/register/returns/$defs/WgcfProfileView","method_result:rotate_keys#/methods/rotate_keys/returns/$defs/WgcfProfileView","method_result:set_endpoint#/methods/set_endpoint/returns/$defs/WgcfProfileView","method_result:status#/methods/status/returns/$defs/WgcfProfileView","method_result:update#/methods/update/returns/$defs/WgcfProfileView"]},
{"run":0,"secret":["no",200,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_result:apply_config#/methods/apply_config/returns/$defs/WgcfProfileView/additionalProperties","method_result:generate_config#/methods/generate_config/returns/$defs/WgcfProfileView/additionalProperties","method_result:refresh#/methods/refresh/returns/$defs/WgcfProfileView/additionalProperties","method_result:register#/methods/register/returns/$defs/WgcfProfileView/additionalProperties","method_result:rotate_keys#/methods/rotate_keys/returns/$defs/WgcfProfileView/additionalProperties","method_result:set_endpoint#/methods/set_endpoint/returns/$defs/WgcfProfileView/additionalProperties","method_result:status#/methods/status/returns/$defs/WgcfProfileView/additionalProperties","method_result:update#/methods/update/returns/$defs/WgcfProfileView/additionalProperties"]},
{"run":0,"category":1,"secret":["unresolved",40,"contents"],"personal":["unresolved",30,"contents"],"restricted":"unresolved","targets":["method_result:apply_config#/methods/apply_config/returns/$defs/WgcfProfileView/properties/addresses","method_result:generate_config#/methods/generate_config/returns/$defs/WgcfProfileView/properties/addresses","method_result:refresh#/methods/refresh/returns/$defs/WgcfProfileView/properties/addresses","method_result:register#/methods/register/returns/$defs/WgcfProfileView/properties/addresses","method_result:rotate_keys#/methods/rotate_keys/returns/$defs/WgcfProfileView/properties/addresses","method_result:set_endpoint#/methods/set_endpoint/returns/$defs/WgcfProfileView/properties/addresses","method_result:status#/methods/status/returns/$defs/WgcfProfileView/properties/addresses","method_result:update#/methods/update/returns/$defs/WgcfProfileView/properties/addresses"]},
{"run":0,"category":1,"secret":["no",40,"model"],"personal":["no",30,"model"],"restricted":"unresolved","targets":["method_result:apply_config#/methods/apply_config/returns/$defs/WgcfProfileView/properties/addresses/items","method_result:generate_config#/methods/generate_config/returns/$defs/WgcfProfileView/properties/addresses/items","method_result:refresh#/methods/refresh/returns/$defs/WgcfProfileView/properties/addresses/items","method_result:register#/methods/register/returns/$defs/WgcfProfileView/properties/addresses/items","method_result:rotate_keys#/methods/rotate_keys/returns/$defs/WgcfProfileView/properties/addresses/items","method_result:set_endpoint#/methods/set_endpoint/returns/$defs/WgcfProfileView/properties/addresses/items","method_result:status#/methods/status/returns/$defs/WgcfProfileView/properties/addresses/items","method_result:update#/methods/update/returns/$defs/WgcfProfileView/properties/addresses/items"]},
{"run":0,"category":1,"type":[6,910],"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:apply_config#/methods/apply_config/returns/$defs/WgcfProfileView/properties/dns","method_result:generate_config#/methods/generate_config/returns/$defs/WgcfProfileView/properties/dns","method_result:refresh#/methods/refresh/returns/$defs/WgcfProfileView/properties/dns","method_result:register#/methods/register/returns/$defs/WgcfProfileView/properties/dns","method_result:rotate_keys#/methods/rotate_keys/returns/$defs/WgcfProfileView/properties/dns","method_result:set_endpoint#/methods/set_endpoint/returns/$defs/WgcfProfileView/properties/dns","method_result:status#/methods/status/returns/$defs/WgcfProfileView/properties/dns","method_result:update#/methods/update/returns/$defs/WgcfProfileView/properties/dns","state#/fields/profiles/field_type/array/object/dns","state#/fields/status/field_type/object/active_profile/field_type/object/dns"]},
{"run":0,"category":1,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["method_result:apply_config#/methods/apply_config/returns/$defs/WgcfProfileView/properties/dns/items","method_result:generate_config#/methods/generate_config/returns/$defs/WgcfProfileView/properties/dns/items","method_result:refresh#/methods/refresh/returns/$defs/WgcfProfileView/properties/dns/items","method_result:register#/methods/register/returns/$defs/WgcfProfileView/properties/dns/items","method_result:rotate_keys#/methods/rotate_keys/returns/$defs/WgcfProfileView/properties/dns/items","method_result:set_endpoint#/methods/set_endpoint/returns/$defs/WgcfProfileView/properties/dns/items","method_result:status#/methods/status/returns/$defs/WgcfProfileView/properties/dns/items","method_result:update#/methods/update/returns/$defs/WgcfProfileView/properties/dns/items"]},
{"run":0,"category":1,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["method_result:apply_config#/methods/apply_config/returns/$defs/WgcfProfileView/properties/endpoint","method_result:generate_config#/methods/generate_config/returns/$defs/WgcfProfileView/properties/endpoint","method_result:refresh#/methods/refresh/returns/$defs/WgcfProfileView/properties/endpoint","method_result:register#/methods/register/returns/$defs/WgcfProfileView/properties/endpoint","method_result:rotate_keys#/methods/rotate_keys/returns/$defs/WgcfProfileView/properties/endpoint","method_result:set_endpoint#/methods/set_endpoint/returns/$defs/WgcfProfileView/properties/endpoint","method_result:status#/methods/status/returns/$defs/WgcfProfileView/properties/endpoint","method_result:update#/methods/update/returns/$defs/WgcfProfileView/properties/endpoint"]},
{"run":0,"category":0,"secret":["no",110,"panel"],"personal":["no",10,"panel"],"restricted":"unresolved","targets":["method_result:apply_config#/methods/apply_config/returns/$defs/WgcfProfileView/properties/interface","method_result:generate_config#/methods/generate_config/returns/$defs/WgcfProfileView/properties/interface","method_result:refresh#/methods/refresh/returns/$defs/WgcfProfileView/properties/interface","method_result:register#/methods/register/returns/$defs/WgcfProfileView/properties/interface","method_result:rotate_keys#/methods/rotate_keys/returns/$defs/WgcfProfileView/properties/interface","method_result:set_endpoint#/methods/set_endpoint/returns/$defs/WgcfProfileView/properties/interface","method_result:status#/methods/status/returns/$defs/WgcfProfileView/properties/interface","method_result:update#/methods/update/returns/$defs/WgcfProfileView/properties/interface"]},
{"run":0,"category":2,"type":[2,850],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:apply_config#/methods/apply_config/returns/$defs/WgcfProfileView/properties/mtu","method_result:generate_config#/methods/generate_config/returns/$defs/WgcfProfileView/properties/mtu","method_result:refresh#/methods/refresh/returns/$defs/WgcfProfileView/properties/mtu","method_result:register#/methods/register/returns/$defs/WgcfProfileView/properties/mtu","method_result:rotate_keys#/methods/rotate_keys/returns/$defs/WgcfProfileView/properties/mtu","method_result:set_endpoint#/methods/set_endpoint/returns/$defs/WgcfProfileView/properties/mtu","method_result:status#/methods/status/returns/$defs/WgcfProfileView/properties/mtu","method_result:update#/methods/update/returns/$defs/WgcfProfileView/properties/mtu"]},
{"run":0,"category":1,"type":[7,990],"secret":["no",10,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_result:apply_config#/methods/apply_config/returns/$defs/WgcfProfileView/properties/peer_public_key","method_result:generate_config#/methods/generate_config/returns/$defs/WgcfProfileView/properties/peer_public_key","method_result:refresh#/methods/refresh/returns/$defs/WgcfProfileView/properties/peer_public_key","method_result:register#/methods/register/returns/$defs/WgcfProfileView/properties/peer_public_key","method_result:rotate_keys#/methods/rotate_keys/returns/$defs/WgcfProfileView/properties/peer_public_key","method_result:set_endpoint#/methods/set_endpoint/returns/$defs/WgcfProfileView/properties/peer_public_key","method_result:status#/methods/status/returns/$defs/WgcfProfileView/properties/peer_public_key","method_result:update#/methods/update/returns/$defs/WgcfProfileView/properties/peer_public_key"]},
{"run":0,"category":0,"type":[0,760],"secret":["no",10,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_result:apply_config#/methods/apply_config/returns/$defs/WgcfProfileView/properties/profile_id","method_result:generate_config#/methods/generate_config/returns/$defs/WgcfProfileView/properties/profile_id","method_result:refresh#/methods/refresh/returns/$defs/WgcfProfileView/properties/profile_id","method_result:register#/methods/register/returns/$defs/WgcfProfileView/properties/profile_id","method_result:rotate_keys#/methods/rotate_keys/returns/$defs/WgcfProfileView/properties/profile_id","method_result:set_endpoint#/methods/set_endpoint/returns/$defs/WgcfProfileView/properties/profile_id","method_result:status#/methods/status/returns/$defs/WgcfProfileView/properties/profile_id","method_result:update#/methods/update/returns/$defs/WgcfProfileView/properties/profile_id"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:apply_config#/methods/apply_config/returns/$defs/WireGuardInterface","method_result:refresh#/methods/refresh/returns/$defs/WireGuardInterface","method_result:register#/methods/register/returns/$defs/WireGuardInterface","method_result:rotate_keys#/methods/rotate_keys/returns/$defs/WireGuardInterface","method_result:status#/methods/status/returns/$defs/WireGuardInterface","method_result:update#/methods/update/returns/$defs/WireGuardInterface","state#/fields/status/field_type/object/kernel/field_type/json_schema/$defs/WireGuardInterface"]},
{"run":0,"secret":["no",160,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:apply_config#/methods/apply_config/returns/$defs/WireGuardInterface/additionalProperties","method_result:refresh#/methods/refresh/returns/$defs/WireGuardInterface/additionalProperties","method_result:register#/methods/register/returns/$defs/WireGuardInterface/additionalProperties","method_result:rotate_keys#/methods/rotate_keys/returns/$defs/WireGuardInterface/additionalProperties","method_result:status#/methods/status/returns/$defs/WireGuardInterface/additionalProperties","method_result:update#/methods/update/returns/$defs/WireGuardInterface/additionalProperties","state#/fields/status/field_type/object/kernel/field_type/json_schema/$defs/WireGuardInterface/additionalProperties"]},
{"run":0,"category":3,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:apply_config#/methods/apply_config/returns/$defs/WireGuardInterface/properties/fwmark","method_result:refresh#/methods/refresh/returns/$defs/WireGuardInterface/properties/fwmark","method_result:register#/methods/register/returns/$defs/WireGuardInterface/properties/fwmark","method_result:rotate_keys#/methods/rotate_keys/returns/$defs/WireGuardInterface/properties/fwmark","method_result:status#/methods/status/returns/$defs/WireGuardInterface/properties/fwmark","method_result:update#/methods/update/returns/$defs/WireGuardInterface/properties/fwmark","state#/fields/status/field_type/object/kernel/field_type/json_schema/$defs/WireGuardInterface/properties/fwmark"]},
{"run":0,"category":1,"type":[8,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:apply_config#/methods/apply_config/returns/$defs/WireGuardInterface/properties/listen_port","method_result:refresh#/methods/refresh/returns/$defs/WireGuardInterface/properties/listen_port","method_result:register#/methods/register/returns/$defs/WireGuardInterface/properties/listen_port","method_result:rotate_keys#/methods/rotate_keys/returns/$defs/WireGuardInterface/properties/listen_port","method_result:status#/methods/status/returns/$defs/WireGuardInterface/properties/listen_port","method_result:update#/methods/update/returns/$defs/WireGuardInterface/properties/listen_port","state#/fields/status/field_type/object/kernel/field_type/json_schema/$defs/WireGuardInterface/properties/listen_port"]},
{"run":0,"category":0,"type":[4,980],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:apply_config#/methods/apply_config/returns/$defs/WireGuardInterface/properties/name","method_result:refresh#/methods/refresh/returns/$defs/WireGuardInterface/properties/name","method_result:register#/methods/register/returns/$defs/WireGuardInterface/properties/name","method_result:rotate_keys#/methods/rotate_keys/returns/$defs/WireGuardInterface/properties/name","method_result:status#/methods/status/returns/$defs/WireGuardInterface/properties/name","method_result:update#/methods/update/returns/$defs/WireGuardInterface/properties/name","state#/fields/status/field_type/object/kernel/field_type/json_schema/$defs/WireGuardInterface/properties/name"]},
{"run":0,"secret":["no",160,"contents"],"personal":["no",70,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:apply_config#/methods/apply_config/returns/$defs/WireGuardInterface/properties/peers","method_result:refresh#/methods/refresh/returns/$defs/WireGuardInterface/properties/peers","method_result:register#/methods/register/returns/$defs/WireGuardInterface/properties/peers","method_result:rotate_keys#/methods/rotate_keys/returns/$defs/WireGuardInterface/properties/peers","method_result:status#/methods/status/returns/$defs/WireGuardInterface/properties/peers","method_result:update#/methods/update/returns/$defs/WireGuardInterface/properties/peers","state#/fields/status/field_type/object/kernel/field_type/json_schema/$defs/WireGuardInterface/properties/peers"]},
{"run":0,"secret":["no",440,"contents"],"personal":["no",60,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:apply_config#/methods/apply_config/returns/$defs/WireGuardInterface/properties/peers/items","method_result:refresh#/methods/refresh/returns/$defs/WireGuardInterface/properties/peers/items","method_result:register#/methods/register/returns/$defs/WireGuardInterface/properties/peers/items","method_result:rotate_keys#/methods/rotate_keys/returns/$defs/WireGuardInterface/properties/peers/items","method_result:status#/methods/status/returns/$defs/WireGuardInterface/properties/peers/items","method_result:update#/methods/update/returns/$defs/WireGuardInterface/properties/peers/items","state#/fields/status/field_type/object/kernel/field_type/json_schema/$defs/WireGuardInterface/properties/peers/items"]},
{"run":0,"category":1,"type":[7,1000],"secret":["no",0,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_result:apply_config#/methods/apply_config/returns/$defs/WireGuardInterface/properties/public_key","method_result:refresh#/methods/refresh/returns/$defs/WireGuardInterface/properties/public_key","method_result:register#/methods/register/returns/$defs/WireGuardInterface/properties/public_key","method_result:rotate_keys#/methods/rotate_keys/returns/$defs/WireGuardInterface/properties/public_key","method_result:status#/methods/status/returns/$defs/WireGuardInterface/properties/public_key","method_result:update#/methods/update/returns/$defs/WireGuardInterface/properties/public_key","state#/fields/status/field_type/object/kernel/field_type/json_schema/$defs/WireGuardInterface/properties/public_key"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",110,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:apply_config#/methods/apply_config/returns/$defs/WireGuardPeer","method_result:refresh#/methods/refresh/returns/$defs/WireGuardPeer","method_result:register#/methods/register/returns/$defs/WireGuardPeer","method_result:rotate_keys#/methods/rotate_keys/returns/$defs/WireGuardPeer","method_result:status#/methods/status/returns/$defs/WireGuardPeer","method_result:update#/methods/update/returns/$defs/WireGuardPeer","state#/fields/status/field_type/object/kernel/field_type/json_schema/$defs/WireGuardPeer"]},
{"run":0,"secret":["no",180,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_result:apply_config#/methods/apply_config/returns/$defs/WireGuardPeer/additionalProperties","method_result:refresh#/methods/refresh/returns/$defs/WireGuardPeer/additionalProperties","method_result:register#/methods/register/returns/$defs/WireGuardPeer/additionalProperties","method_result:rotate_keys#/methods/rotate_keys/returns/$defs/WireGuardPeer/additionalProperties","method_result:status#/methods/status/returns/$defs/WireGuardPeer/additionalProperties","method_result:update#/methods/update/returns/$defs/WireGuardPeer/additionalProperties","state#/fields/status/field_type/object/kernel/field_type/json_schema/$defs/WireGuardPeer/additionalProperties"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",20,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:apply_config#/methods/apply_config/returns/$defs/WireGuardPeer/properties/allowed_ips","method_result:refresh#/methods/refresh/returns/$defs/WireGuardPeer/properties/allowed_ips","method_result:register#/methods/register/returns/$defs/WireGuardPeer/properties/allowed_ips","method_result:rotate_keys#/methods/rotate_keys/returns/$defs/WireGuardPeer/properties/allowed_ips","method_result:status#/methods/status/returns/$defs/WireGuardPeer/properties/allowed_ips","method_result:update#/methods/update/returns/$defs/WireGuardPeer/properties/allowed_ips","state#/fields/status/field_type/object/kernel/field_type/json_schema/$defs/WireGuardPeer/properties/allowed_ips"]},
{"run":0,"category":1,"type":[9,990],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"yes","reasons":[0],"targets":["method_result:apply_config#/methods/apply_config/returns/$defs/WireGuardPeer/properties/allowed_ips/items","method_result:refresh#/methods/refresh/returns/$defs/WireGuardPeer/properties/allowed_ips/items","method_result:register#/methods/register/returns/$defs/WireGuardPeer/properties/allowed_ips/items","method_result:rotate_keys#/methods/rotate_keys/returns/$defs/WireGuardPeer/properties/allowed_ips/items","method_result:status#/methods/status/returns/$defs/WireGuardPeer/properties/allowed_ips/items","method_result:update#/methods/update/returns/$defs/WireGuardPeer/properties/allowed_ips/items","state#/fields/status/field_type/object/kernel/field_type/json_schema/$defs/WireGuardPeer/properties/allowed_ips/items"]},
{"run":0,"category":1,"type":[8,820],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:apply_config#/methods/apply_config/returns/$defs/WireGuardPeer/properties/endpoint","method_result:refresh#/methods/refresh/returns/$defs/WireGuardPeer/properties/endpoint","method_result:register#/methods/register/returns/$defs/WireGuardPeer/properties/endpoint","method_result:rotate_keys#/methods/rotate_keys/returns/$defs/WireGuardPeer/properties/endpoint","method_result:status#/methods/status/returns/$defs/WireGuardPeer/properties/endpoint","method_result:update#/methods/update/returns/$defs/WireGuardPeer/properties/endpoint","state#/fields/status/field_type/object/kernel/field_type/json_schema/$defs/WireGuardPeer/properties/endpoint"]},
{"run":0,"category":7,"type":[10,1000],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:apply_config#/methods/apply_config/returns/$defs/WireGuardPeer/properties/latest_handshake_unix","method_result:refresh#/methods/refresh/returns/$defs/WireGuardPeer/properties/latest_handshake_unix","method_result:register#/methods/register/returns/$defs/WireGuardPeer/properties/latest_handshake_unix","method_result:rotate_keys#/methods/rotate_keys/returns/$defs/WireGuardPeer/properties/latest_handshake_unix","method_result:status#/methods/status/returns/$defs/WireGuardPeer/properties/latest_handshake_unix","method_result:update#/methods/update/returns/$defs/WireGuardPeer/properties/latest_handshake_unix","state#/fields/status/field_type/object/kernel/field_type/json_schema/$defs/WireGuardPeer/properties/latest_handshake_unix"]},
{"run":0,"category":7,"type":[11,950],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:apply_config#/methods/apply_config/returns/$defs/WireGuardPeer/properties/persistent_keepalive","method_result:refresh#/methods/refresh/returns/$defs/WireGuardPeer/properties/persistent_keepalive","method_result:register#/methods/register/returns/$defs/WireGuardPeer/properties/persistent_keepalive","method_result:rotate_keys#/methods/rotate_keys/returns/$defs/WireGuardPeer/properties/persistent_keepalive","method_result:status#/methods/status/returns/$defs/WireGuardPeer/properties/persistent_keepalive","method_result:update#/methods/update/returns/$defs/WireGuardPeer/properties/persistent_keepalive","state#/fields/status/field_type/object/kernel/field_type/json_schema/$defs/WireGuardPeer/properties/persistent_keepalive"]},
{"run":0,"category":1,"type":[7,1000],"secret":["no",0,"model"],"personal":["no",100,"model"],"restricted":"no","targets":["method_result:apply_config#/methods/apply_config/returns/$defs/WireGuardPeer/properties/public_key","method_result:refresh#/methods/refresh/returns/$defs/WireGuardPeer/properties/public_key","method_result:register#/methods/register/returns/$defs/WireGuardPeer/properties/public_key","method_result:rotate_keys#/methods/rotate_keys/returns/$defs/WireGuardPeer/properties/public_key","method_result:status#/methods/status/returns/$defs/WireGuardPeer/properties/public_key","method_result:update#/methods/update/returns/$defs/WireGuardPeer/properties/public_key","state#/fields/status/field_type/object/kernel/field_type/json_schema/$defs/WireGuardPeer/properties/public_key"]},
{"run":0,"category":2,"secret":["no",0,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:apply_config#/methods/apply_config/returns/$defs/WireGuardPeer/properties/rx_bytes","method_result:refresh#/methods/refresh/returns/$defs/WireGuardPeer/properties/rx_bytes","method_result:register#/methods/register/returns/$defs/WireGuardPeer/properties/rx_bytes","method_result:rotate_keys#/methods/rotate_keys/returns/$defs/WireGuardPeer/properties/rx_bytes","method_result:status#/methods/status/returns/$defs/WireGuardPeer/properties/rx_bytes","method_result:update#/methods/update/returns/$defs/WireGuardPeer/properties/rx_bytes","state#/fields/status/field_type/object/kernel/field_type/json_schema/$defs/WireGuardPeer/properties/rx_bytes"]},
{"run":0,"category":2,"secret":["no",0,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_result:apply_config#/methods/apply_config/returns/$defs/WireGuardPeer/properties/tx_bytes","method_result:refresh#/methods/refresh/returns/$defs/WireGuardPeer/properties/tx_bytes","method_result:register#/methods/register/returns/$defs/WireGuardPeer/properties/tx_bytes","method_result:rotate_keys#/methods/rotate_keys/returns/$defs/WireGuardPeer/properties/tx_bytes","method_result:status#/methods/status/returns/$defs/WireGuardPeer/properties/tx_bytes","method_result:update#/methods/update/returns/$defs/WireGuardPeer/properties/tx_bytes","state#/fields/status/field_type/object/kernel/field_type/json_schema/$defs/WireGuardPeer/properties/tx_bytes"]},
{"run":0,"secret":["no",160,"contents"],"personal":["no",10,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:apply_config#/methods/apply_config/returns/$defs/WireGuardState","method_result:refresh#/methods/refresh/returns/$defs/WireGuardState","method_result:register#/methods/register/returns/$defs/WireGuardState","method_result:rotate_keys#/methods/rotate_keys/returns/$defs/WireGuardState","method_result:status#/methods/status/returns/$defs/WireGuardState","method_result:update#/methods/update/returns/$defs/WireGuardState","state#/fields/status/field_type/object/kernel/field_type/json_schema/$defs/WireGuardState"]},
{"run":0,"secret":["no",90,"contents"],"personal":["no",30,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:apply_config#/methods/apply_config/returns/$defs/WireGuardState/properties/interfaces","method_result:refresh#/methods/refresh/returns/$defs/WireGuardState/properties/interfaces","method_result:register#/methods/register/returns/$defs/WireGuardState/properties/interfaces","method_result:rotate_keys#/methods/rotate_keys/returns/$defs/WireGuardState/properties/interfaces","method_result:status#/methods/status/returns/$defs/WireGuardState/properties/interfaces","method_result:update#/methods/update/returns/$defs/WireGuardState/properties/interfaces","state#/fields/status/field_type/object/kernel/field_type/json_schema/$defs/WireGuardState/properties/interfaces"]},
{"run":0,"secret":["no",450,"contents"],"personal":["no",10,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:apply_config#/methods/apply_config/returns/$defs/WireGuardState/properties/interfaces/items","method_result:refresh#/methods/refresh/returns/$defs/WireGuardState/properties/interfaces/items","method_result:register#/methods/register/returns/$defs/WireGuardState/properties/interfaces/items","method_result:rotate_keys#/methods/rotate_keys/returns/$defs/WireGuardState/properties/interfaces/items","method_result:status#/methods/status/returns/$defs/WireGuardState/properties/interfaces/items","method_result:update#/methods/update/returns/$defs/WireGuardState/properties/interfaces/items","state#/fields/status/field_type/object/kernel/field_type/json_schema/$defs/WireGuardState/properties/interfaces/items"]},
{"run":0,"secret":["no",140,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:apply_config#/methods/apply_config/returns/additionalProperties"]},
{"run":0,"secret":["no",110,"contents"],"personal":["no",20,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:apply_config#/methods/apply_config/returns/properties/kernel"]},
{"run":0,"secret":["no",50,"contents"],"personal":["no",80,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:apply_config#/methods/apply_config/returns/properties/profile"]},
{"run":0,"category":0,"type":[12,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:apply_config#/methods/apply_config/returns/properties/revision"]},
{"run":0,"secret":["no",850,"contents"],"personal":["no",120,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:generate_config#/methods/generate_config/returns"]},
{"run":0,"secret":["no",360,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:generate_config#/methods/generate_config/returns/additionalProperties"]},
{"run":0,"secret":["no",790,"contents"],"personal":["no",70,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:generate_config#/methods/generate_config/returns/properties/profile"]},
{"run":0,"category":0,"type":[12,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:generate_config#/methods/generate_config/returns/properties/revision"]},
{"run":0,"secret":["no",670,"contents"],"personal":["yes",50,"contents"],"restricted":"yes","reasons":[0,1],"targets":["method_result:refresh#/methods/refresh/returns"]},
{"run":0,"secret":["no",120,"contents"],"personal":["yes",320,"contents"],"restricted":"yes","reasons":[1],"targets":["method_result:refresh#/methods/refresh/returns/$defs/WgcfAccountView","method_result:register#/methods/register/returns/$defs/WgcfAccountView","method_result:rotate_keys#/methods/rotate_keys/returns/$defs/WgcfAccountView","method_result:status#/methods/status/returns/$defs/WgcfAccountView","method_result:update#/methods/update/returns/$defs/WgcfAccountView"]},
{"run":0,"secret":["no",130,"schema"],"personal":["no",50,"schema"],"restricted":"no","targets":["method_result:refresh#/methods/refresh/returns/$defs/WgcfAccountView/additionalProperties","method_result:register#/methods/register/returns/$defs/WgcfAccountView/additionalProperties","method_result:rotate_keys#/methods/rotate_keys/returns/$defs/WgcfAccountView/additionalProperties","method_result:status#/methods/status/returns/$defs/WgcfAccountView/additionalProperties","method_result:update#/methods/update/returns/$defs/WgcfAccountView/additionalProperties"]},
{"run":0,"category":3,"type":[3,1000],"secret":["no",10,"model"],"personal":["no",50,"model"],"restricted":"no","targets":["method_result:refresh#/methods/refresh/returns/$defs/WgcfAccountView/properties/account_type","method_result:register#/methods/register/returns/$defs/WgcfAccountView/properties/account_type","method_result:rotate_keys#/methods/rotate_keys/returns/$defs/WgcfAccountView/properties/account_type","method_result:status#/methods/status/returns/$defs/WgcfAccountView/properties/account_type","method_result:update#/methods/update/returns/$defs/WgcfAccountView/properties/account_type"]},
{"run":0,"category":7,"type":[10,880],"secret":["no",0,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:refresh#/methods/refresh/returns/$defs/WgcfAccountView/properties/created","method_result:register#/methods/register/returns/$defs/WgcfAccountView/properties/created","method_result:rotate_keys#/methods/rotate_keys/returns/$defs/WgcfAccountView/properties/created","method_result:status#/methods/status/returns/$defs/WgcfAccountView/properties/created","method_result:update#/methods/update/returns/$defs/WgcfAccountView/properties/created"]},
{"run":0,"category":0,"secret":["no",30,"panel"],"personal":["yes",400,"owner"],"restricted":"yes","reasons":[1],"targets":["method_result:refresh#/methods/refresh/returns/$defs/WgcfAccountView/properties/id","method_result:register#/methods/register/returns/$defs/WgcfAccountView/properties/id","method_result:rotate_keys#/methods/rotate_keys/returns/$defs/WgcfAccountView/properties/id","method_result:status#/methods/status/returns/$defs/WgcfAccountView/properties/id","method_result:update#/methods/update/returns/$defs/WgcfAccountView/properties/id"]},
{"run":0,"category":2,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:refresh#/methods/refresh/returns/$defs/WgcfAccountView/properties/premium_data","method_result:register#/methods/register/returns/$defs/WgcfAccountView/properties/premium_data","method_result:rotate_keys#/methods/rotate_keys/returns/$defs/WgcfAccountView/properties/premium_data","method_result:status#/methods/status/returns/$defs/WgcfAccountView/properties/premium_data","method_result:update#/methods/update/returns/$defs/WgcfAccountView/properties/premium_data"]},
{"run":0,"category":8,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:refresh#/methods/refresh/returns/$defs/WgcfAccountView/properties/quota","method_result:register#/methods/register/returns/$defs/WgcfAccountView/properties/quota","method_result:rotate_keys#/methods/rotate_keys/returns/$defs/WgcfAccountView/properties/quota","method_result:status#/methods/status/returns/$defs/WgcfAccountView/properties/quota","method_result:update#/methods/update/returns/$defs/WgcfAccountView/properties/quota"]},
{"run":0,"category":8,"type":[13,1000],"secret":["no",0,"model"],"personal":["no",250,"model"],"restricted":"unresolved","targets":["method_result:refresh#/methods/refresh/returns/$defs/WgcfAccountView/properties/referral_count","method_result:register#/methods/register/returns/$defs/WgcfAccountView/properties/referral_count","method_result:rotate_keys#/methods/rotate_keys/returns/$defs/WgcfAccountView/properties/referral_count","method_result:status#/methods/status/returns/$defs/WgcfAccountView/properties/referral_count","method_result:update#/methods/update/returns/$defs/WgcfAccountView/properties/referral_count"]},
{"run":0,"category":7,"type":[11,740],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:refresh#/methods/refresh/returns/$defs/WgcfAccountView/properties/referral_renewal_countdown","method_result:register#/methods/register/returns/$defs/WgcfAccountView/properties/referral_renewal_countdown","method_result:rotate_keys#/methods/rotate_keys/returns/$defs/WgcfAccountView/properties/referral_renewal_countdown","method_result:status#/methods/status/returns/$defs/WgcfAccountView/properties/referral_renewal_countdown","method_result:update#/methods/update/returns/$defs/WgcfAccountView/properties/referral_renewal_countdown"]},
{"run":0,"category":3,"type":[3,830],"secret":["no",10,"model"],"personal":["no",40,"model"],"restricted":"no","targets":["method_result:refresh#/methods/refresh/returns/$defs/WgcfAccountView/properties/role","method_result:register#/methods/register/returns/$defs/WgcfAccountView/properties/role","method_result:rotate_keys#/methods/rotate_keys/returns/$defs/WgcfAccountView/properties/role","method_result:status#/methods/status/returns/$defs/WgcfAccountView/properties/role","method_result:update#/methods/update/returns/$defs/WgcfAccountView/properties/role"]},
{"run":0,"category":7,"type":[10,960],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:refresh#/methods/refresh/returns/$defs/WgcfAccountView/properties/updated","method_result:register#/methods/register/returns/$defs/WgcfAccountView/properties/updated","method_result:rotate_keys#/methods/rotate_keys/returns/$defs/WgcfAccountView/properties/updated","method_result:status#/methods/status/returns/$defs/WgcfAccountView/properties/updated","method_result:update#/methods/update/returns/$defs/WgcfAccountView/properties/updated"]},
{"run":0,"category":5,"type":[14,890],"secret":["no",0,"schema"],"personal":["no",100,"schema"],"restricted":"no","targets":["method_result:refresh#/methods/refresh/returns/$defs/WgcfAccountView/properties/warp_plus","method_result:register#/methods/register/returns/$defs/WgcfAccountView/properties/warp_plus","method_result:rotate_keys#/methods/rotate_keys/returns/$defs/WgcfAccountView/properties/warp_plus","method_result:status#/methods/status/returns/$defs/WgcfAccountView/properties/warp_plus","method_result:update#/methods/update/returns/$defs/WgcfAccountView/properties/warp_plus"]},
{"run":0,"secret":["no",180,"contents"],"personal":["yes",80,"contents"],"restricted":"yes","reasons":[1],"targets":["method_result:refresh#/methods/refresh/returns/$defs/WgcfDeviceView","method_result:register#/methods/register/returns/$defs/WgcfDeviceView","method_result:rotate_keys#/methods/rotate_keys/returns/$defs/WgcfDeviceView","method_result:status#/methods/status/returns/$defs/WgcfDeviceView","method_result:update#/methods/update/returns/$defs/WgcfDeviceView"]},
{"run":0,"secret":["no",170,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_result:refresh#/methods/refresh/returns/$defs/WgcfDeviceView/additionalProperties","method_result:register#/methods/register/returns/$defs/WgcfDeviceView/additionalProperties","method_result:rotate_keys#/methods/rotate_keys/returns/$defs/WgcfDeviceView/additionalProperties","method_result:status#/methods/status/returns/$defs/WgcfDeviceView/additionalProperties","method_result:update#/methods/update/returns/$defs/WgcfDeviceView/additionalProperties"]},
{"run":0,"category":7,"type":[10,990],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:refresh#/methods/refresh/returns/$defs/WgcfDeviceView/properties/created","method_result:register#/methods/register/returns/$defs/WgcfDeviceView/properties/created","method_result:rotate_keys#/methods/rotate_keys/returns/$defs/WgcfDeviceView/properties/created","method_result:status#/methods/status/returns/$defs/WgcfDeviceView/properties/created","method_result:update#/methods/update/returns/$defs/WgcfDeviceView/properties/created"]},
{"run":0,"category":5,"secret":["no",0,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:refresh#/methods/refresh/returns/$defs/WgcfDeviceView/properties/enabled","method_result:register#/methods/register/returns/$defs/WgcfDeviceView/properties/enabled","method_result:rotate_keys#/methods/rotate_keys/returns/$defs/WgcfDeviceView/properties/enabled","method_result:status#/methods/status/returns/$defs/WgcfDeviceView/properties/enabled","method_result:update#/methods/update/returns/$defs/WgcfDeviceView/properties/enabled"]},
{"run":0,"category":0,"secret":["no",30,"model"],"personal":["yes",80,"owner"],"restricted":"yes","reasons":[1],"targets":["method_result:refresh#/methods/refresh/returns/$defs/WgcfDeviceView/properties/id","method_result:register#/methods/register/returns/$defs/WgcfDeviceView/properties/id","method_result:rotate_keys#/methods/rotate_keys/returns/$defs/WgcfDeviceView/properties/id","method_result:status#/methods/status/returns/$defs/WgcfDeviceView/properties/id","method_result:update#/methods/update/returns/$defs/WgcfDeviceView/properties/id"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:refresh#/methods/refresh/returns/$defs/WgcfDeviceView/properties/model","method_result:register#/methods/register/returns/$defs/WgcfDeviceView/properties/model","method_result:rotate_keys#/methods/rotate_keys/returns/$defs/WgcfDeviceView/properties/model","method_result:status#/methods/status/returns/$defs/WgcfDeviceView/properties/model","method_result:update#/methods/update/returns/$defs/WgcfDeviceView/properties/model"]},
{"run":0,"category":0,"type":[4,990],"secret":["no",10,"model"],"personal":["no",70,"model"],"restricted":"no","targets":["method_result:refresh#/methods/refresh/returns/$defs/WgcfDeviceView/properties/name","method_result:register#/methods/register/returns/$defs/WgcfDeviceView/properties/name","method_result:rotate_keys#/methods/rotate_keys/returns/$defs/WgcfDeviceView/properties/name","method_result:status#/methods/status/returns/$defs/WgcfDeviceView/properties/name","method_result:update#/methods/update/returns/$defs/WgcfDeviceView/properties/name"]},
{"run":0,"category":1,"type":[7,990],"secret":["no",0,"model"],"personal":["no",70,"model"],"restricted":"no","targets":["method_result:refresh#/methods/refresh/returns/$defs/WgcfDeviceView/properties/public_key","method_result:register#/methods/register/returns/$defs/WgcfDeviceView/properties/public_key","method_result:rotate_keys#/methods/rotate_keys/returns/$defs/WgcfDeviceView/properties/public_key","method_result:status#/methods/status/returns/$defs/WgcfDeviceView/properties/public_key","method_result:update#/methods/update/returns/$defs/WgcfDeviceView/properties/public_key"]},
{"run":0,"category":3,"type":[3,990],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:refresh#/methods/refresh/returns/$defs/WgcfDeviceView/properties/type","method_result:register#/methods/register/returns/$defs/WgcfDeviceView/properties/type","method_result:rotate_keys#/methods/rotate_keys/returns/$defs/WgcfDeviceView/properties/type","method_result:status#/methods/status/returns/$defs/WgcfDeviceView/properties/type","method_result:update#/methods/update/returns/$defs/WgcfDeviceView/properties/type"]},
{"run":0,"category":7,"type":[10,990],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:refresh#/methods/refresh/returns/$defs/WgcfDeviceView/properties/updated","method_result:register#/methods/register/returns/$defs/WgcfDeviceView/properties/updated","method_result:rotate_keys#/methods/rotate_keys/returns/$defs/WgcfDeviceView/properties/updated","method_result:status#/methods/status/returns/$defs/WgcfDeviceView/properties/updated","method_result:update#/methods/update/returns/$defs/WgcfDeviceView/properties/updated"]},
{"run":0,"category":5,"type":[14,850],"secret":["no",0,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:refresh#/methods/refresh/returns/$defs/WgcfDeviceView/properties/warp_enabled","method_result:register#/methods/register/returns/$defs/WgcfDeviceView/properties/warp_enabled","method_result:rotate_keys#/methods/rotate_keys/returns/$defs/WgcfDeviceView/properties/warp_enabled","method_result:status#/methods/status/returns/$defs/WgcfDeviceView/properties/warp_enabled","method_result:update#/methods/update/returns/$defs/WgcfDeviceView/properties/warp_enabled"]},
{"run":0,"secret":["no",230,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_result:refresh#/methods/refresh/returns/additionalProperties"]},
{"run":0,"secret":["no",50,"contents"],"personal":["yes",640,"contents"],"restricted":"yes","reasons":[1],"targets":["method_result:refresh#/methods/refresh/returns/properties/account"]},
{"run":0,"secret":["no",50,"contents"],"personal":["no",90,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:refresh#/methods/refresh/returns/properties/active_profile"]},
{"run":0,"secret":["no",590,"contents"],"personal":["no",110,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:refresh#/methods/refresh/returns/properties/active_profile/anyOf/0"]},
{"run":0,"category":6,"secret":["no",10,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:refresh#/methods/refresh/returns/properties/active_profile/anyOf/1"]},
{"run":0,"secret":["no",80,"contents"],"personal":["yes",90,"contents"],"restricted":"yes","reasons":[1],"targets":["method_result:refresh#/methods/refresh/returns/properties/device"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:refresh#/methods/refresh/returns/properties/kernel","method_result:register#/methods/register/returns/properties/kernel","method_result:rotate_keys#/methods/rotate_keys/returns/properties/kernel","method_result:status#/methods/status/returns/properties/kernel","method_result:update#/methods/update/returns/properties/kernel","state#/fields/status/field_type/object/kernel"]},
{"run":0,"secret":["no",610,"contents"],"personal":["no",20,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:refresh#/methods/refresh/returns/properties/kernel/anyOf/0"]},
{"run":0,"category":6,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:refresh#/methods/refresh/returns/properties/kernel/anyOf/1"]},
{"run":0,"category":0,"type":[12,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:refresh#/methods/refresh/returns/properties/revision"]},
{"run":0,"secret":["no",660,"contents"],"personal":["yes",90,"contents"],"restricted":"yes","reasons":[0,1],"targets":["method_result:register#/methods/register/returns"]},
{"run":0,"secret":["no",190,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_result:register#/methods/register/returns/additionalProperties"]},
{"run":0,"secret":["no",60,"contents"],"personal":["yes",590,"contents"],"restricted":"yes","reasons":[1],"targets":["method_result:register#/methods/register/returns/properties/account"]},
{"run":0,"secret":["no",60,"contents"],"personal":["no",110,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:register#/methods/register/returns/properties/active_profile"]},
{"run":0,"secret":["no",460,"contents"],"personal":["no",90,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:register#/methods/register/returns/properties/active_profile/anyOf/0"]},
{"run":0,"category":6,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:register#/methods/register/returns/properties/active_profile/anyOf/1"]},
{"run":0,"secret":["no",90,"contents"],"personal":["yes",90,"contents"],"restricted":"yes","reasons":[1],"targets":["method_result:register#/methods/register/returns/properties/device"]},
{"run":0,"secret":["no",630,"contents"],"personal":["no",20,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:register#/methods/register/returns/properties/kernel/anyOf/0"]},
{"run":0,"category":6,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:register#/methods/register/returns/properties/kernel/anyOf/1"]},
{"run":0,"category":0,"type":[12,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:register#/methods/register/returns/properties/revision"]},
{"run":0,"secret":["no",680,"contents"],"personal":["yes",50,"contents"],"restricted":"yes","reasons":[0,1],"targets":["method_result:rotate_keys#/methods/rotate_keys/returns"]},
{"run":0,"secret":["no",300,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:rotate_keys#/methods/rotate_keys/returns/additionalProperties"]},
{"run":0,"secret":["no",60,"contents"],"personal":["yes",520,"contents"],"restricted":"yes","reasons":[1],"targets":["method_result:rotate_keys#/methods/rotate_keys/returns/properties/account"]},
{"run":0,"secret":["no",110,"contents"],"personal":["no",80,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:rotate_keys#/methods/rotate_keys/returns/properties/active_profile"]},
{"run":0,"secret":["no",580,"contents"],"personal":["no",140,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:rotate_keys#/methods/rotate_keys/returns/properties/active_profile/anyOf/0"]},
{"run":0,"category":6,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:rotate_keys#/methods/rotate_keys/returns/properties/active_profile/anyOf/1"]},
{"run":0,"secret":["no",70,"contents"],"personal":["yes",50,"contents"],"restricted":"yes","reasons":[1],"targets":["method_result:rotate_keys#/methods/rotate_keys/returns/properties/device"]},
{"run":0,"secret":["no",630,"contents"],"personal":["no",10,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:rotate_keys#/methods/rotate_keys/returns/properties/kernel/anyOf/0"]},
{"run":0,"category":3,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:rotate_keys#/methods/rotate_keys/returns/properties/kernel/anyOf/1"]},
{"run":0,"category":0,"type":[12,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:rotate_keys#/methods/rotate_keys/returns/properties/revision"]},
{"run":0,"secret":["no",370,"contents"],"personal":["no",30,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:set_endpoint#/methods/set_endpoint/returns"]},
{"run":0,"secret":["no",90,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:set_endpoint#/methods/set_endpoint/returns/additionalProperties"]},
{"run":0,"secret":["no",310,"contents"],"personal":["no",90,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:set_endpoint#/methods/set_endpoint/returns/properties/profile"]},
{"run":0,"category":0,"type":[12,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:set_endpoint#/methods/set_endpoint/returns/properties/revision"]},
{"run":0,"secret":["no",110,"contents"],"personal":["yes",40,"contents"],"restricted":"yes","reasons":[0,1],"targets":["method_result:status#/methods/status/returns"]},
{"run":0,"secret":["no",50,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:status#/methods/status/returns/additionalProperties"]},
{"run":0,"secret":["no",40,"contents"],"personal":["yes",580,"contents"],"restricted":"yes","reasons":[1],"targets":["method_result:status#/methods/status/returns/properties/account"]},
{"run":0,"category":0,"secret":["no",20,"contents"],"personal":["no",50,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:status#/methods/status/returns/properties/active_profile"]},
{"run":0,"secret":["no",210,"contents"],"personal":["no",60,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:status#/methods/status/returns/properties/active_profile/anyOf/0"]},
{"run":0,"category":6,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:status#/methods/status/returns/properties/active_profile/anyOf/1"]},
{"run":0,"secret":["no",50,"contents"],"personal":["yes",60,"contents"],"restricted":"yes","reasons":[1],"targets":["method_result:status#/methods/status/returns/properties/device"]},
{"run":0,"secret":["no",80,"contents"],"personal":["no",10,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:status#/methods/status/returns/properties/kernel/anyOf/0"]},
{"run":0,"category":3,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:status#/methods/status/returns/properties/kernel/anyOf/1"]},
{"run":0,"category":0,"type":[12,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:status#/methods/status/returns/properties/revision"]},
{"run":0,"secret":["no",440,"contents"],"personal":["yes",70,"contents"],"restricted":"yes","reasons":[0,1],"targets":["method_result:update#/methods/update/returns"]},
{"run":0,"secret":["no",130,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:update#/methods/update/returns/additionalProperties"]},
{"run":0,"secret":["no",60,"contents"],"personal":["yes",600,"contents"],"restricted":"yes","reasons":[1],"targets":["method_result:update#/methods/update/returns/properties/account"]},
{"run":0,"secret":["no",80,"contents"],"personal":["no",90,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:update#/methods/update/returns/properties/active_profile"]},
{"run":0,"secret":["no",530,"contents"],"personal":["no",160,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:update#/methods/update/returns/properties/active_profile/anyOf/0"]},
{"run":0,"category":6,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:update#/methods/update/returns/properties/active_profile/anyOf/1"]},
{"run":0,"secret":["no",50,"contents"],"personal":["yes",70,"contents"],"restricted":"yes","reasons":[1],"targets":["method_result:update#/methods/update/returns/properties/device"]},
{"run":0,"secret":["no",380,"contents"],"personal":["no",20,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:update#/methods/update/returns/properties/kernel/anyOf/0"]},
{"run":0,"category":6,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:update#/methods/update/returns/properties/kernel/anyOf/1"]},
{"run":0,"category":0,"type":[12,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:update#/methods/update/returns/properties/revision"]},
{"run":0,"secret":["unresolved",700,"contents"],"personal":["unresolved",80,"contents"],"restricted":"unresolved","targets":["state#/fields/config"]},
{"run":0,"category":1,"secret":["no",60,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["state#/fields/config/field_type/object/interface"]},
{"run":0,"secret":["no",510,"contents"],"personal":["no",100,"contents"],"restricted":"yes","reasons":[0],"targets":["state#/fields/profiles"]},
{"run":0,"secret":["no",330,"contents"],"personal":["no",130,"contents"],"restricted":"yes","reasons":[0],"targets":["state#/fields/profiles/field_type/array"]},
{"run":0,"secret":["unresolved",40,"contents"],"personal":["unresolved",80,"contents"],"restricted":"unresolved","targets":["state#/fields/profiles/field_type/array/object/addresses"]},
{"run":0,"category":1,"secret":["no",40,"model"],"personal":["no",50,"model"],"restricted":"unresolved","targets":["state#/fields/profiles/field_type/array/object/addresses/field_type/array"]},
{"run":0,"category":1,"type":[1,760],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"yes","reasons":[0],"targets":["state#/fields/profiles/field_type/array/object/dns/field_type/array"]},
{"run":0,"category":1,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"unresolved","targets":["state#/fields/profiles/field_type/array/object/endpoint"]},
{"run":0,"category":0,"secret":["no",260,"panel"],"personal":["no",10,"panel"],"restricted":"no","targets":["state#/fields/profiles/field_type/array/object/interface"]},
{"run":0,"category":2,"type":[2,880],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/profiles/field_type/array/object/mtu"]},
{"run":0,"category":1,"type":[7,970],"secret":["no",10,"model"],"personal":["no",60,"model"],"restricted":"no","targets":["state#/fields/profiles/field_type/array/object/peer_public_key"]},
{"run":0,"category":0,"type":[0,750],"secret":["no",30,"model"],"personal":["no",40,"model"],"restricted":"no","targets":["state#/fields/profiles/field_type/array/object/profile_id"]},
{"run":0,"secret":["no",30,"contents"],"personal":["yes",10,"contents"],"restricted":"yes","reasons":[0,1],"targets":["state#/fields/status"]},
{"run":0,"secret":["no",60,"contents"],"personal":["yes",410,"contents"],"restricted":"yes","reasons":[1],"targets":["state#/fields/status/field_type/object/account"]},
{"run":0,"category":3,"type":[3,1000],"secret":["no",0,"model"],"personal":["no",50,"model"],"restricted":"no","targets":["state#/fields/status/field_type/object/account/field_type/object/account_type"]},
{"run":0,"category":7,"type":[10,890],"secret":["no",0,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/status/field_type/object/account/field_type/object/created"]},
{"run":0,"category":0,"secret":["no",20,"panel"],"personal":["yes",340,"owner"],"restricted":"yes","reasons":[1],"targets":["state#/fields/status/field_type/object/account/field_type/object/id"]},
{"run":0,"category":2,"secret":["no",10,"model"],"personal":["no",50,"model"],"restricted":"no","targets":["state#/fields/status/field_type/object/account/field_type/object/premium_data"]},
{"run":0,"category":8,"secret":["no",0,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/status/field_type/object/account/field_type/object/quota"]},
{"run":0,"category":8,"type":[13,1000],"secret":["no",0,"model"],"personal":["no",80,"model"],"restricted":"no","targets":["state#/fields/status/field_type/object/account/field_type/object/referral_count"]},
{"run":0,"category":7,"type":[11,810],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/status/field_type/object/account/field_type/object/referral_renewal_countdown"]},
{"run":0,"category":3,"type":[3,870],"secret":["no",10,"model"],"personal":["no",40,"model"],"restricted":"no","targets":["state#/fields/status/field_type/object/account/field_type/object/role"]},
{"run":0,"category":7,"type":[10,940],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/status/field_type/object/account/field_type/object/updated"]},
{"run":0,"category":5,"type":[14,940],"secret":["no",10,"schema"],"personal":["no",60,"schema"],"restricted":"no","targets":["state#/fields/status/field_type/object/account/field_type/object/warp_plus"]},
{"run":0,"secret":["no",80,"contents"],"personal":["no",70,"contents"],"restricted":"yes","reasons":[0],"targets":["state#/fields/status/field_type/object/active_profile"]},
{"run":0,"category":1,"secret":["unresolved",10,"contents"],"personal":["unresolved",30,"contents"],"restricted":"unresolved","targets":["state#/fields/status/field_type/object/active_profile/field_type/object/addresses"]},
{"run":0,"category":1,"secret":["no",40,"model"],"personal":["no",70,"model"],"restricted":"unresolved","targets":["state#/fields/status/field_type/object/active_profile/field_type/object/addresses/field_type/array"]},
{"run":0,"category":1,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["state#/fields/status/field_type/object/active_profile/field_type/object/dns/field_type/array"]},
{"run":0,"category":1,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["state#/fields/status/field_type/object/active_profile/field_type/object/endpoint"]},
{"run":0,"category":0,"secret":["no",320,"panel"],"personal":["no",10,"panel"],"restricted":"unresolved","targets":["state#/fields/status/field_type/object/active_profile/field_type/object/interface"]},
{"run":0,"category":2,"type":[2,910],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/status/field_type/object/active_profile/field_type/object/mtu"]},
{"run":0,"category":1,"type":[7,990],"secret":["no",0,"model"],"personal":["no",50,"model"],"restricted":"no","targets":["state#/fields/status/field_type/object/active_profile/field_type/object/peer_public_key"]},
{"run":0,"category":0,"type":[0,750],"secret":["no",20,"model"],"personal":["no",40,"model"],"restricted":"no","targets":["state#/fields/status/field_type/object/active_profile/field_type/object/profile_id"]},
{"run":0,"secret":["no",60,"contents"],"personal":["yes",80,"contents"],"restricted":"yes","reasons":[1],"targets":["state#/fields/status/field_type/object/device"]},
{"run":0,"category":7,"type":[10,950],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/status/field_type/object/device/field_type/object/created"]},
{"run":0,"category":5,"secret":["no",0,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["state#/fields/status/field_type/object/device/field_type/object/enabled"]},
{"run":0,"category":0,"secret":["no",20,"model"],"personal":["yes",50,"owner"],"restricted":"yes","reasons":[1],"targets":["state#/fields/status/field_type/object/device/field_type/object/id"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/status/field_type/object/device/field_type/object/model"]},
{"run":0,"category":0,"type":[4,960],"secret":["no",10,"model"],"personal":["no",60,"model"],"restricted":"no","targets":["state#/fields/status/field_type/object/device/field_type/object/name"]},
{"run":0,"category":1,"type":[7,980],"secret":["no",10,"model"],"personal":["no",190,"model"],"restricted":"no","targets":["state#/fields/status/field_type/object/device/field_type/object/public_key"]},
{"run":0,"category":3,"type":[3,990],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/status/field_type/object/device/field_type/object/type"]},
{"run":0,"category":7,"type":[10,990],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/status/field_type/object/device/field_type/object/updated"]},
{"run":0,"category":5,"type":[14,750],"secret":["no",0,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["state#/fields/status/field_type/object/device/field_type/object/warp_enabled"]},
{"run":0,"secret":["no",170,"contents"],"personal":["no",240,"contents"],"restricted":"yes","reasons":[0],"targets":["state#/fields/status/field_type/object/kernel/field_type/json_schema"]},
{"run":0,"secret":["no",160,"contents"],"personal":["no",10,"contents"],"restricted":"yes","reasons":[0],"targets":["state#/fields/status/field_type/object/kernel/field_type/json_schema/anyOf/0"]},
{"run":0,"category":3,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["state#/fields/status/field_type/object/kernel/field_type/json_schema/anyOf/1"]},
{"run":0,"category":0,"type":[12,990],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/status/field_type/object/revision"]}
]}"####,
    }
}
// End source-owned Jev field context.
