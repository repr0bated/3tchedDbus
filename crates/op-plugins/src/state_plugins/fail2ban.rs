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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3f5a1b49e67459f6151dd4e0839e42b33ff309fcdf69f4304b5410c4c1edb32f","unstructured":"no"} */ /// Number of bans the daemon reports it applied.
    pub affected: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct UnbanIpOutput {
    pub jail: String,
    pub ip: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2f36c8562e017716c62c9a5d50e981556e225b621d187187a6dd4ddace40797b","unstructured":"no"} */ /// Number of bans the daemon reports it removed.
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
        annotations_json: r####"{
"group#3f5a1b49e67459f6151dd4e0839e42b33ff309fcdf69f4304b5410c4c1edb32f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3f5a1b49e67459f6151dd4e0839e42b33ff309fcdf69f4304b5410c4c1edb32f","unstructured":"no","targets":["method_result:ban_ip#/methods/ban_ip/returns/properties/affected"]},
"group#2f36c8562e017716c62c9a5d50e981556e225b621d187187a6dd4ddace40797b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2f36c8562e017716c62c9a5d50e981556e225b621d187187a6dd4ddace40797b","unstructured":"no","targets":["method_result:unban_ip#/methods/unban_ip/returns/properties/affected"]},
"group#18c7ecbe8c4494bf545683a1562ee590cbadb0c76c14bd39c6ed7a3045f263bb":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"18c7ecbe8c4494bf545683a1562ee590cbadb0c76c14bd39c6ed7a3045f263bb","unstructured":"yes","targets":["state#/fields/jails"]},
"group#e7618da59c64e9fa31fcd186c7150c82d0d1a44a7700db7f9b0cfe99f9b751ef":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e7618da59c64e9fa31fcd186c7150c82d0d1a44a7700db7f9b0cfe99f9b751ef","unstructured":"yes","targets":["state#/fields/jails/field_type/array"]},
"group#8362858535886ac88f2990e38839db126dc78861a4c8b1e47ea0fdf23083a830":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8362858535886ac88f2990e38839db126dc78861a4c8b1e47ea0fdf23083a830","unstructured":"yes","targets":["state#/fields/jails/field_type/array/object/banned_ips"]},
"group#af1789df82d715a922f22db6fb62655c7892023e973cf95711ce1757a2f1e7bc":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"af1789df82d715a922f22db6fb62655c7892023e973cf95711ce1757a2f1e7bc","unstructured":"yes","targets":["state#/fields/jails/field_type/array/object/banned_ips/field_type/array"]},
"group#59c3e366becb5e81a2f13d4542f844076e4c600125e70b76c10d3bb24617ded5":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"59c3e366becb5e81a2f13d4542f844076e4c600125e70b76c10d3bb24617ded5","unstructured":"no","targets":["state#/fields/jails/field_type/array/object/currently_banned"]},
"group#61a6c673e77abaadda6233c41b6f0da971a10a8527c5f5be9a9bb67950905ee4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"61a6c673e77abaadda6233c41b6f0da971a10a8527c5f5be9a9bb67950905ee4","unstructured":"no","targets":["state#/fields/jails/field_type/array/object/currently_failed"]},
"group#5fb73449d9bacd8b933e8f116b593c9a3b6da6e2f674e2a57b4843d5e1eeacb8":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5fb73449d9bacd8b933e8f116b593c9a3b6da6e2f674e2a57b4843d5e1eeacb8","unstructured":"yes","targets":["state#/fields/jails/field_type/array/object/jail"]},
"group#bd8f484271440403dcba51cf6ab90ef14c61527cd61c345e6b76695876b298d4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bd8f484271440403dcba51cf6ab90ef14c61527cd61c345e6b76695876b298d4","unstructured":"unresolved","targets":["state#/fields/jails/field_type/array/object/monitor_source_kind"]},
"group#94eb90bcbcc42c751e863356ac6901ebb30ffaf4427553a50472480886993184":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"94eb90bcbcc42c751e863356ac6901ebb30ffaf4427553a50472480886993184","unstructured":"yes","targets":["state#/fields/jails/field_type/array/object/monitored_sources"]},
"group#b6ebee3cd4bba4263e3913948845236396c401a89bce567afd3aceb5df269d00":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b6ebee3cd4bba4263e3913948845236396c401a89bce567afd3aceb5df269d00","unstructured":"yes","targets":["state#/fields/jails/field_type/array/object/monitored_sources/field_type/array"]},
"group#58587ba26afd6588fca151e1b736d6b5f02262fc5f500e80e108375c7f15aba6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"58587ba26afd6588fca151e1b736d6b5f02262fc5f500e80e108375c7f15aba6","unstructured":"no","targets":["state#/fields/jails/field_type/array/object/total_banned"]},
"group#d5e36ded1c2682cac17159d7ddcf82aa851141d23db705befe0afe7badeb148b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d5e36ded1c2682cac17159d7ddcf82aa851141d23db705befe0afe7badeb148b","unstructured":"no","targets":["state#/fields/jails/field_type/array/object/total_failed"]},
"group#d1e12a1b4a09a902828db74c63788cf417197e8889f6495ac5b08669d5892bc4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d1e12a1b4a09a902828db74c63788cf417197e8889f6495ac5b08669d5892bc4","unstructured":"yes","targets":["method_input:ban_ip#/methods/ban_ip/args"]},
"group#d8b48bc3b71de7e98132d8181e8cb3fc17375fd4785dc00970f48158ad2cd141":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d8b48bc3b71de7e98132d8181e8cb3fc17375fd4785dc00970f48158ad2cd141","unstructured":"no","targets":["method_input:ban_ip#/methods/ban_ip/args/additionalProperties"]},
"group#6b03aeb56ef6536fabc2f7a61b08a4a0b6f18d06d315d8eddde7f381cb05a409":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6b03aeb56ef6536fabc2f7a61b08a4a0b6f18d06d315d8eddde7f381cb05a409","unstructured":"yes","targets":["method_input:ban_ip#/methods/ban_ip/args/properties/ip"]},
"group#75b3af777d7f225354ffca69c15c3b2281aa6c5224f6100e125e434a9dc34c0c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"75b3af777d7f225354ffca69c15c3b2281aa6c5224f6100e125e434a9dc34c0c","unstructured":"yes","targets":["method_input:ban_ip#/methods/ban_ip/args/properties/jail"]},
"group#992548ea86a5ff96d8a0efc470a718cead51af94b75e91fe009e231137f5926b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"992548ea86a5ff96d8a0efc470a718cead51af94b75e91fe009e231137f5926b","unstructured":"yes","targets":["method_result:ban_ip#/methods/ban_ip/returns"]},
"group#23b5f46936dc34845e35a20a80fac178fe588a971d7e5ab65c256bd8c4079f89":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"23b5f46936dc34845e35a20a80fac178fe588a971d7e5ab65c256bd8c4079f89","unstructured":"yes","targets":["method_result:ban_ip#/methods/ban_ip/returns/properties/ip"]},
"group#23d4c22f4d9bfa4b4704224624daf4ca482ce002d4b4a9410116005df28d8cd2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"23d4c22f4d9bfa4b4704224624daf4ca482ce002d4b4a9410116005df28d8cd2","unstructured":"yes","targets":["method_result:ban_ip#/methods/ban_ip/returns/properties/jail"]},
"group#dd75b0a44eb62d84a0017b2c34e7c60d585ba1a96088b385b8dbe61eb8b004e3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"dd75b0a44eb62d84a0017b2c34e7c60d585ba1a96088b385b8dbe61eb8b004e3","unstructured":"unresolved","targets":["method_input:get_jail_status#/methods/get_jail_status/args"]},
"group#9c1e658c1c441726e79bbcd935eede91435223391cd698e460a035915df3636e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9c1e658c1c441726e79bbcd935eede91435223391cd698e460a035915df3636e","unstructured":"no","targets":["method_input:get_jail_status#/methods/get_jail_status/args/additionalProperties"]},
"group#9205bfd9fd00c35e3cdfae8b233e47e36522afaef4e11a8eacf9d729783f2d4f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9205bfd9fd00c35e3cdfae8b233e47e36522afaef4e11a8eacf9d729783f2d4f","unstructured":"yes","targets":["method_input:get_jail_status#/methods/get_jail_status/args/properties/jail"]},
"group#8c00052e3b450d3896ce4632fffb7c3c05d3905a13aaede36f1d1df9b6485d7f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8c00052e3b450d3896ce4632fffb7c3c05d3905a13aaede36f1d1df9b6485d7f","unstructured":"yes","targets":["method_result:get_jail_status#/methods/get_jail_status/returns"]},
"group#493578a6450212ef1521999422ddf4a024b2013cffe2c8704efeddca1688bec0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"493578a6450212ef1521999422ddf4a024b2013cffe2c8704efeddca1688bec0","unstructured":"yes","targets":["method_result:get_jail_status#/methods/get_jail_status/returns/$defs/MonitorSourceKind"]},
"group#f50106bc36d8521fc127eb67c453f7e778dec89e875fe9556f8665f3003da376":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f50106bc36d8521fc127eb67c453f7e778dec89e875fe9556f8665f3003da376","unstructured":"yes","targets":["method_result:get_jail_status#/methods/get_jail_status/returns/properties/banned_ips"]},
"group#5022d1df23c67457cb6cc376177ae1c2195ee6cd9a4ff2b7ff63f47abeafeee7":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5022d1df23c67457cb6cc376177ae1c2195ee6cd9a4ff2b7ff63f47abeafeee7","unstructured":"yes","targets":["method_result:get_jail_status#/methods/get_jail_status/returns/properties/banned_ips/items"]},
"group#a18c75cd43b6e4bf45da4efd4d6aa6c286fe0144f080ba82d89247a2d78a03f7":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a18c75cd43b6e4bf45da4efd4d6aa6c286fe0144f080ba82d89247a2d78a03f7","unstructured":"no","targets":["method_result:get_jail_status#/methods/get_jail_status/returns/properties/currently_banned"]},
"group#4a2dc145150ca663a1d2f5d268f2a31779b85b9bbb3593c011f2412d55c64e8d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4a2dc145150ca663a1d2f5d268f2a31779b85b9bbb3593c011f2412d55c64e8d","unstructured":"no","targets":["method_result:get_jail_status#/methods/get_jail_status/returns/properties/currently_failed"]},
"group#ac693d5eb7ee6901da529f594aa1df1e77b76805e8881f8bd5496d963ec3c8dd":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ac693d5eb7ee6901da529f594aa1df1e77b76805e8881f8bd5496d963ec3c8dd","unstructured":"yes","targets":["method_result:get_jail_status#/methods/get_jail_status/returns/properties/jail"]},
"group#4bcfe087b9fc05fc066ba92d962226334f36ecbfe475f26c79c2bf327d490c00":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4bcfe087b9fc05fc066ba92d962226334f36ecbfe475f26c79c2bf327d490c00","unstructured":"no","targets":["method_result:get_jail_status#/methods/get_jail_status/returns/properties/monitor_source_kind"]},
"group#0815c55192d889afd0e6e7515dc3b5ed02ff2daf74d06c04c8005cf1df4a7980":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0815c55192d889afd0e6e7515dc3b5ed02ff2daf74d06c04c8005cf1df4a7980","unstructured":"yes","targets":["method_result:get_jail_status#/methods/get_jail_status/returns/properties/monitored_sources"]},
"group#583828f03c7032dad43c5ca9f8c45a3022a5197a71776fda962a5ccd29a315eb":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"583828f03c7032dad43c5ca9f8c45a3022a5197a71776fda962a5ccd29a315eb","unstructured":"yes","targets":["method_result:get_jail_status#/methods/get_jail_status/returns/properties/monitored_sources/items"]},
"group#9000de716a96fe71d5083bd101872aceb38534f978949c9b2428e4e13703dda4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"9000de716a96fe71d5083bd101872aceb38534f978949c9b2428e4e13703dda4","unstructured":"no","targets":["method_result:get_jail_status#/methods/get_jail_status/returns/properties/total_banned"]},
"group#5c13f27b8e23aa8aee36ce99956dc1228dae5c31f0400dfb4bd2df77ae98d4d4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"5c13f27b8e23aa8aee36ce99956dc1228dae5c31f0400dfb4bd2df77ae98d4d4","unstructured":"no","targets":["method_result:get_jail_status#/methods/get_jail_status/returns/properties/total_failed"]},
"group#5c5e7fc3365f4f189b406bfd7e08b19f94279516924f1b9863f00a8c80bf3247":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5c5e7fc3365f4f189b406bfd7e08b19f94279516924f1b9863f00a8c80bf3247","unstructured":"unresolved","targets":["method_input:reload#/methods/reload/args"]},
"group#0a3b3f2c775ae1e4d2dd7741f92717b6e1cd0e1b8b12ee3a6fc831e9639c848d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0a3b3f2c775ae1e4d2dd7741f92717b6e1cd0e1b8b12ee3a6fc831e9639c848d","unstructured":"yes","targets":["method_result:reload#/methods/reload/returns"]},
"group#55221dd4ab1618628eea57c93f3ba612fea7c58b678f26bb09b358c5bed9084e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"55221dd4ab1618628eea57c93f3ba612fea7c58b678f26bb09b358c5bed9084e","unstructured":"no","targets":["method_result:reload#/methods/reload/returns/properties/reloaded"]},
"group#f564094737a978633e5dea6aef90e8a3b43957ceefa35a342bdcb07a27c37626":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f564094737a978633e5dea6aef90e8a3b43957ceefa35a342bdcb07a27c37626","unstructured":"yes","targets":["method_result:reload#/methods/reload/returns/properties/scope"]},
"group#bfc5b7adee81fc81b5857425661b952a369f150e62a855fe136baa6fc3a838b4":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"bfc5b7adee81fc81b5857425661b952a369f150e62a855fe136baa6fc3a838b4","unstructured":"unresolved","targets":["method_input:unban_ip#/methods/unban_ip/args"]},
"group#243d499688310b8fe59931bdd1079944cfdefdccad0bc93c57694bb11bbb6997":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"243d499688310b8fe59931bdd1079944cfdefdccad0bc93c57694bb11bbb6997","unstructured":"no","targets":["method_input:unban_ip#/methods/unban_ip/args/additionalProperties"]},
"group#cda482c66b1739d4a6e7dac11154a0f859c4f8d6960e9bdb9aa4c135cfcb3802":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cda482c66b1739d4a6e7dac11154a0f859c4f8d6960e9bdb9aa4c135cfcb3802","unstructured":"yes","targets":["method_input:unban_ip#/methods/unban_ip/args/properties/ip"]},
"group#cee4f425312c1db27f389e38606b14c34fcf8e14bc8912a5759ab0770239b544":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cee4f425312c1db27f389e38606b14c34fcf8e14bc8912a5759ab0770239b544","unstructured":"yes","targets":["method_input:unban_ip#/methods/unban_ip/args/properties/jail"]},
"group#88529e6716bbab3be7ce71e6734dab415bc7c21b04bb2a158629991fbd9b619d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"88529e6716bbab3be7ce71e6734dab415bc7c21b04bb2a158629991fbd9b619d","unstructured":"yes","targets":["method_result:unban_ip#/methods/unban_ip/returns"]},
"group#ee2a22427819be27d853feac3bcccc6455d64d6bdeaa7b08d325b4d378323b8f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ee2a22427819be27d853feac3bcccc6455d64d6bdeaa7b08d325b4d378323b8f","unstructured":"yes","targets":["method_result:unban_ip#/methods/unban_ip/returns/properties/ip"]},
"group#05f3c409bbe0a5c6ef1cc94dbf86b93389fc253355db6913ae33ee542410718c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"05f3c409bbe0a5c6ef1cc94dbf86b93389fc253355db6913ae33ee542410718c","unstructured":"yes","targets":["method_result:unban_ip#/methods/unban_ip/returns/properties/jail"]}
}"####,
    }
}
// End source-owned Jev field context.
