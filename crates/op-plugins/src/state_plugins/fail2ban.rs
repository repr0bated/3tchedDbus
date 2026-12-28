//! Fail2ban control-plane schema.
//!
//! Runtime calls use the daemon's configured Unix control socket through the
//! native adapter in `fail2ban_methods`; this module never invents daemon state.

use anyhow::{Result, bail};
use async_trait::async_trait;
use op_state::{ApplyResult, Checkpoint, DiffMetadata, PluginCapabilities, StateDiff, StatePlugin};
use op_state_store::PluginSchema;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use simd_json::OwnedValue as Value;

#[derive(Debug, Clone, Serialize, Deserialize, Default, JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.security.plugin.fail2ban.schema@v2"))]
#[schemars(extend("x-oscal-category" = "security"))]
pub struct Fail2banState {
    pub jails: Vec<JailStatusOutput>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct JailInput {
    pub jail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BanIpInput {
    pub jail: String,
    pub ip: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum MonitorSourceKind {
    Files,
    Journal,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct JailStatusOutput {
    pub jail: String,
    pub currently_failed: u64,
    pub total_failed: u64,
    pub currently_banned: u64,
    pub total_banned: u64,
    pub banned_ips: Vec<String>,
    pub monitor_source_kind: MonitorSourceKind,
    pub monitored_sources: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct BanIpOutput {
    pub jail: String,
    pub ip: String,
    /// Number of bans the daemon reports it applied.
    pub affected: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct UnbanIpOutput {
    pub jail: String,
    pub ip: String,
    /// Number of bans the daemon reports it removed.
    pub affected: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ReloadOutput {
    pub scope: String,
    pub reloaded: bool,
}

pub struct Fail2banPlugin;

impl Fail2banPlugin {
    pub fn new() -> Self {
        Self
    }
}

impl Default for Fail2banPlugin {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl StatePlugin for Fail2banPlugin {
    fn name(&self) -> &str {
        "fail2ban"
    }

    fn version(&self) -> &str {
        "2.0.0"
    }

    fn schema(&self) -> Option<PluginSchema> {
        Some(fail2ban_schema().subsidiary(|capability| matches!(capability, "fail2ban.read")))
    }

    async fn calculate_diff(&self, _current: &Value, _desired: &Value) -> Result<StateDiff> {
        Ok(StateDiff {
            plugin: self.name().to_string(),
            actions: vec![],
            metadata: DiffMetadata {
                timestamp: chrono::Utc::now().timestamp(),
                current_hash: String::new(),
                desired_hash: String::new(),
            },
        })
    }

    async fn apply_state(&self, _diff: &StateDiff) -> Result<ApplyResult> {
        Ok(ApplyResult {
            success: true,
            changes_applied: vec![],
            errors: vec![],
            checkpoint: None,
        })
    }

    async fn verify_state(&self, _desired: &Value) -> Result<bool> {
        bail!("Fail2ban StatePlugin verification is unsupported")
    }

    async fn create_checkpoint(&self) -> Result<Checkpoint> {
        bail!("Fail2ban StatePlugin checkpoints are unsupported")
    }

    async fn rollback(&self, _checkpoint: &Checkpoint) -> Result<()> {
        bail!("Fail2ban StatePlugin rollback is unsupported")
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

pub(crate) fn fail2ban_schema() -> PluginSchema {
    let root = serde_json::to_value(schemars::schema_for!(Fail2banState))
        .expect("schemars schema serializes to JSON");
    let mut schema = super::schemars_adapter::plugin_schema_from_json(
        "fail2ban",
        "2.0.0",
        "Fail2ban jail status and daemon-native ban control",
        &root,
    );
    schema.category = "security".to_string();

    use super::plugin_scaffold_helpers::{EmptyInput, method_decl_from_schemars_with_output};
    use op_state_store::SideEffect;

    schema.methods.insert(
        "ban_ip".to_string(),
        method_decl_from_schemars_with_output::<BanIpInput, BanIpOutput>(
            "ban_ip",
            SideEffect::Mutation,
            false,
            "fail2ban.write",
            "mut.security.fail2ban.ip.ban@v2",
        ),
    );
    schema.methods.insert(
        "unban_ip".to_string(),
        method_decl_from_schemars_with_output::<BanIpInput, UnbanIpOutput>(
            "unban_ip",
            SideEffect::Mutation,
            false,
            "fail2ban.write",
            "mut.security.fail2ban.ip.unban@v2",
        ),
    );
    schema.methods.insert(
        "get_jail_status".to_string(),
        method_decl_from_schemars_with_output::<JailInput, JailStatusOutput>(
            "get_jail_status",
            SideEffect::Read,
            true,
            "fail2ban.read",
            "obs.security.fail2ban.jail.status@v2",
        ),
    );
    schema.methods.insert(
        "reload".to_string(),
        method_decl_from_schemars_with_output::<EmptyInput, ReloadOutput>(
            "reload",
            SideEffect::Mutation,
            false,
            "fail2ban.write",
            "mut.security.fail2ban.service.reload@v2",
        ),
    );

    schema.capabilities.insert(
        "fail2ban.read".to_string(),
        op_state_store::CapabilityDecl {
            id: "fail2ban.read".to_string(),
            description: "Grants: get_jail_status.".to_string(),
        },
    );
    schema.capabilities.insert(
        "fail2ban.write".to_string(),
        op_state_store::CapabilityDecl {
            id: "fail2ban.write".to_string(),
        description: "Grants daemon-native ban_ip and unban_ip; reload requires a validated configuration stream.".to_string(),
        },
    );
    schema
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn methods_are_typed_and_names_match_keys() {
        let schema = fail2ban_schema();
        assert_eq!(schema.version, "2.0.0");
        for name in ["ban_ip", "unban_ip", "get_jail_status", "reload"] {
            let method = &schema.methods[name];
            assert_eq!(method.name, name);
            assert!(method.returns.is_some());
        }
        assert!(schema.example.is_none());
    }
}

inventory::submit! {
    crate::default_registry::PluginReg::new("fail2ban", |_ctx| std::sync::Arc::new(Fail2banPlugin::new()))
}

// Source-owned Jev field context. Candidate classifications require review.
inventory::submit! {
    op_blob::field_context::PluginFieldContexts {
        plugin_id: "fail2ban",
        contract_sha256: "aa0f6908744bf62081f2fa6fdff6350b4f8875489443be2741cd70ca04884abb",
        annotations_json: r####"{"version":2,"runs":[{"model":"jev-1.16.0","questions_sha256":"ccbfe5b0f3852cf895b03e49d8f616019e7b471535a6ecde2ba77def254c27a3","date":"2026-12-28"}],"categories":["networking_infrastructure_systems","identifiers_references","quantities","enumerations_sets_choice"],"types":["ip_address","name","count","enum"],"restricted_reasons":["personal","network"],"labels":[
{"run":0,"secret":["no",20,"contents"],"personal":["yes",210,"contents"],"restricted":"yes","reasons":[0,1],"targets":["method_input:ban_ip#/methods/ban_ip/args"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",100,"schema"],"restricted":"no","targets":["method_input:ban_ip#/methods/ban_ip/args/additionalProperties"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",10,"panel"],"personal":["yes",330,"owner"],"restricted":"yes","reasons":[0,1],"targets":["method_input:ban_ip#/methods/ban_ip/args/properties/ip"]},
{"run":0,"category":1,"type":[1,830],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:ban_ip#/methods/ban_ip/args/properties/jail"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_input:get_jail_status#/methods/get_jail_status/args"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_input:get_jail_status#/methods/get_jail_status/args/additionalProperties"]},
{"run":0,"category":1,"type":[1,840],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:get_jail_status#/methods/get_jail_status/args/properties/jail"]},
{"run":0,"secret":["no",30,"model"],"personal":["no",40,"model"],"restricted":"unresolved","targets":["method_input:reload#/methods/reload/args"]},
{"run":0,"secret":["no",30,"contents"],"personal":["yes",180,"contents"],"restricted":"yes","reasons":[0,1],"targets":["method_input:unban_ip#/methods/unban_ip/args"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",60,"schema"],"restricted":"no","targets":["method_input:unban_ip#/methods/unban_ip/args/additionalProperties"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",10,"panel"],"personal":["yes",300,"owner"],"restricted":"yes","reasons":[0,1],"targets":["method_input:unban_ip#/methods/unban_ip/args/properties/ip"]},
{"run":0,"category":1,"type":[1,850],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:unban_ip#/methods/unban_ip/args/properties/jail"]},
{"run":0,"secret":["no",20,"contents"],"personal":["yes",170,"contents"],"restricted":"yes","reasons":[0,1],"targets":["method_result:ban_ip#/methods/ban_ip/returns"]},
{"run":0,"category":2,"type":[2,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:ban_ip#/methods/ban_ip/returns/properties/affected"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",10,"panel"],"personal":["yes",340,"owner"],"restricted":"yes","reasons":[0,1],"targets":["method_result:ban_ip#/methods/ban_ip/returns/properties/ip"]},
{"run":0,"category":1,"type":[1,910],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:ban_ip#/methods/ban_ip/returns/properties/jail"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"yes","reasons":[1],"targets":["method_result:get_jail_status#/methods/get_jail_status/returns"]},
{"run":0,"category":3,"type":[3,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_jail_status#/methods/get_jail_status/returns/$defs/MonitorSourceKind"]},
{"run":0,"category":0,"type":[0,990],"secret":["no",10,"contents"],"personal":["no",250,"contents"],"restricted":"yes","reasons":[1],"targets":["method_result:get_jail_status#/methods/get_jail_status/returns/properties/banned_ips"]},
{"run":0,"category":0,"type":[0,990],"secret":["no",10,"model"],"personal":["no",160,"model"],"restricted":"yes","reasons":[1],"targets":["method_result:get_jail_status#/methods/get_jail_status/returns/properties/banned_ips/items"]},
{"run":0,"category":2,"type":[2,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_jail_status#/methods/get_jail_status/returns/properties/currently_banned"]},
{"run":0,"category":2,"type":[2,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_jail_status#/methods/get_jail_status/returns/properties/currently_failed"]},
{"run":0,"category":1,"type":[1,960],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_jail_status#/methods/get_jail_status/returns/properties/jail"]},
{"run":0,"category":3,"type":[3,1000],"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:get_jail_status#/methods/get_jail_status/returns/properties/monitor_source_kind"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",30,"contents"],"restricted":"unresolved","targets":["method_result:get_jail_status#/methods/get_jail_status/returns/properties/monitored_sources"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",30,"model"],"restricted":"unresolved","targets":["method_result:get_jail_status#/methods/get_jail_status/returns/properties/monitored_sources/items"]},
{"run":0,"category":2,"type":[2,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_jail_status#/methods/get_jail_status/returns/properties/total_banned"]},
{"run":0,"category":2,"type":[2,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_jail_status#/methods/get_jail_status/returns/properties/total_failed"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_result:reload#/methods/reload/returns"]},
{"run":0,"category":3,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:reload#/methods/reload/returns/properties/reloaded"]},
{"run":0,"category":1,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:reload#/methods/reload/returns/properties/scope"]},
{"run":0,"secret":["no",20,"contents"],"personal":["yes",90,"contents"],"restricted":"yes","reasons":[0,1],"targets":["method_result:unban_ip#/methods/unban_ip/returns"]},
{"run":0,"category":2,"type":[2,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:unban_ip#/methods/unban_ip/returns/properties/affected"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",10,"panel"],"personal":["yes",320,"owner"],"restricted":"yes","reasons":[0,1],"targets":["method_result:unban_ip#/methods/unban_ip/returns/properties/ip"]},
{"run":0,"category":1,"type":[1,930],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:unban_ip#/methods/unban_ip/returns/properties/jail"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"yes","reasons":[1],"targets":["state#/fields/jails"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",20,"contents"],"restricted":"yes","reasons":[1],"targets":["state#/fields/jails/field_type/array"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",240,"contents"],"restricted":"yes","reasons":[1],"targets":["state#/fields/jails/field_type/array/object/banned_ips"]},
{"run":0,"category":0,"type":[0,890],"secret":["no",10,"model"],"personal":["no",140,"model"],"restricted":"yes","reasons":[1],"targets":["state#/fields/jails/field_type/array/object/banned_ips/field_type/array"]},
{"run":0,"category":2,"type":[2,1000],"secret":["no",10,"model"],"personal":["no",50,"model"],"restricted":"no","targets":["state#/fields/jails/field_type/array/object/currently_banned"]},
{"run":0,"category":2,"type":[2,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/jails/field_type/array/object/currently_failed"]},
{"run":0,"category":1,"type":[1,930],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/jails/field_type/array/object/jail"]},
{"run":0,"category":3,"type":[3,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/jails/field_type/array/object/monitor_source_kind"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",60,"contents"],"restricted":"unresolved","targets":["state#/fields/jails/field_type/array/object/monitored_sources"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",30,"model"],"restricted":"unresolved","targets":["state#/fields/jails/field_type/array/object/monitored_sources/field_type/array"]},
{"run":0,"category":2,"type":[2,1000],"secret":["no",0,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/jails/field_type/array/object/total_banned"]},
{"run":0,"category":2,"type":[2,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/jails/field_type/array/object/total_failed"]}
]}"####,
    }
}
// End source-owned Jev field context.
