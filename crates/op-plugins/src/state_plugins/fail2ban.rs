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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6768f7533cffdd955dba5818bbf90eeffc447978f11dd785d57f0aaef0b8e2aa","unstructured":"no"} */ /// Number of bans the daemon reports it applied.
    pub affected: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct UnbanIpOutput {
    pub jail: String,
    pub ip: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"de286a384bb79c313f4f7bcaa52dbb90d8c68196c70e6f60a30c47b10ec472fd","unstructured":"no"} */ /// Number of bans the daemon reports it removed.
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
"group#6768f7533cffdd955dba5818bbf90eeffc447978f11dd785d57f0aaef0b8e2aa":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6768f7533cffdd955dba5818bbf90eeffc447978f11dd785d57f0aaef0b8e2aa","unstructured":"no","targets":["method_result:ban_ip#/methods/ban_ip/returns/properties/affected"]},
"group#de286a384bb79c313f4f7bcaa52dbb90d8c68196c70e6f60a30c47b10ec472fd":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"de286a384bb79c313f4f7bcaa52dbb90d8c68196c70e6f60a30c47b10ec472fd","unstructured":"no","targets":["method_result:unban_ip#/methods/unban_ip/returns/properties/affected"]},
"group#568b0e164232a5212d2101d0ca9106ab990df1dc1b0db047464fbc65b8f220d5":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[130,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"568b0e164232a5212d2101d0ca9106ab990df1dc1b0db047464fbc65b8f220d5","unstructured":"yes","targets":["state#/fields/jails"]},
"group#04abd05c2a914ec61207e7de5c93f9ee8983f1faeb5824fe6cf550e3a49ae6cb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[0,1000],"pii":[310,690]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"04abd05c2a914ec61207e7de5c93f9ee8983f1faeb5824fe6cf550e3a49ae6cb","unstructured":"yes","targets":["state#/fields/jails/field_type/array"]},
"group#45da7bab5eaa7a0cb5fb4f86a4abe7e9f819a53e9d5cb3e32172a0e51b556acd":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[480,540]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"45da7bab5eaa7a0cb5fb4f86a4abe7e9f819a53e9d5cb3e32172a0e51b556acd","unstructured":"yes","targets":["state#/fields/jails/field_type/array/object/banned_ips"]},
"group#8ac2c32752d9a5e39460672367ee65ba8bbd800ee393715db739e3b0ccc99fb4":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[0,1000],"pii":[450,550]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8ac2c32752d9a5e39460672367ee65ba8bbd800ee393715db739e3b0ccc99fb4","unstructured":"yes","targets":["state#/fields/jails/field_type/array/object/banned_ips/field_type/array"]},
"group#3ed550f6790e2b7e111f289fd86c8d98ca10f03b480c54cef0fecbc9475fda1a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[40,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3ed550f6790e2b7e111f289fd86c8d98ca10f03b480c54cef0fecbc9475fda1a","unstructured":"no","targets":["state#/fields/jails/field_type/array/object/currently_banned"]},
"group#da7c469af50deb35947ac5fc6241c67812ee9c649be761f90ef1dd376197e054":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"da7c469af50deb35947ac5fc6241c67812ee9c649be761f90ef1dd376197e054","unstructured":"no","targets":["state#/fields/jails/field_type/array/object/currently_failed"]},
"group#8de251843b7ef61493bdce07ec040da4142aa22c67987adfc788c7f2e7111ee8":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[40,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8de251843b7ef61493bdce07ec040da4142aa22c67987adfc788c7f2e7111ee8","unstructured":"yes","targets":["state#/fields/jails/field_type/array/object/jail"]},
"group#7af6105ea5e3b219b62ce89dd1ff7c22eee193ebc5a282e5dcd58b24213e9351":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7af6105ea5e3b219b62ce89dd1ff7c22eee193ebc5a282e5dcd58b24213e9351","unstructured":"unresolved","targets":["state#/fields/jails/field_type/array/object/monitor_source_kind"]},
"group#a9adbf4e287676583d299f335d9d39e33be421eb61e74827c0baed071f544ad7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[300,680]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a9adbf4e287676583d299f335d9d39e33be421eb61e74827c0baed071f544ad7","unstructured":"yes","targets":["state#/fields/jails/field_type/array/object/monitored_sources"]},
"group#c30547373e4390b224c137503e1aa06c55ecc76e883422a02cb500ba8159d1af":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[10,1000],"pii":[290,720]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c30547373e4390b224c137503e1aa06c55ecc76e883422a02cb500ba8159d1af","unstructured":"yes","targets":["state#/fields/jails/field_type/array/object/monitored_sources/field_type/array"]},
"group#2980437c358931c85aab216acb9026c1aa5774f205f33dc393cce4816b7eec69":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2980437c358931c85aab216acb9026c1aa5774f205f33dc393cce4816b7eec69","unstructured":"no","targets":["state#/fields/jails/field_type/array/object/total_banned"]},
"group#f7f3280f6907dc16e89d93e089248e7f343dc8fed88b8bcf9cec5d25b14a6914":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f7f3280f6907dc16e89d93e089248e7f343dc8fed88b8bcf9cec5d25b14a6914","unstructured":"no","targets":["state#/fields/jails/field_type/array/object/total_failed"]},
"group#6597be837ca36e56d5cb3c30d887048cc214804fd8596dc2b03df72457e0c088":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"infrastructure","ip":[10,990],"pii":[780,660]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6597be837ca36e56d5cb3c30d887048cc214804fd8596dc2b03df72457e0c088","unstructured":"yes","targets":["method_input:ban_ip#/methods/ban_ip/args"]},
"group#7de19a74ee584040fddabbf71cb355f372f4537b1253e98203edeac9aa1bafe1":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"code_schema","ip":[10,990],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7de19a74ee584040fddabbf71cb355f372f4537b1253e98203edeac9aa1bafe1","unstructured":"no","targets":["method_input:ban_ip#/methods/ban_ip/args/additionalProperties"]},
"group#360e3cb7e81784bbf40a9fb91c0187db74dd1707b01a29a64855fbba9826f978":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[10,990],"pii":[680,580]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"360e3cb7e81784bbf40a9fb91c0187db74dd1707b01a29a64855fbba9826f978","unstructured":"yes","targets":["method_input:ban_ip#/methods/ban_ip/args/properties/ip"]},
"group#21b2154c9061026aec6e8fb5860a0aaf5a4d821ce88595428b849d2ed68063ce":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"21b2154c9061026aec6e8fb5860a0aaf5a4d821ce88595428b849d2ed68063ce","unstructured":"yes","targets":["method_input:ban_ip#/methods/ban_ip/args/properties/jail"]},
"group#7810290f4a75d43debcb7c7459ca5838195c3eb99aa9ae319d7a5ae9c307d830":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"infrastructure","ip":[10,990],"pii":[600,530]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7810290f4a75d43debcb7c7459ca5838195c3eb99aa9ae319d7a5ae9c307d830","unstructured":"yes","targets":["method_result:ban_ip#/methods/ban_ip/returns"]},
"group#bc62f78033739d1b37089dd2336d6d80bd3ffd6e3f1998628fc5e5f4e580d5a9":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[10,1000],"pii":[600,510]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bc62f78033739d1b37089dd2336d6d80bd3ffd6e3f1998628fc5e5f4e580d5a9","unstructured":"yes","targets":["method_result:ban_ip#/methods/ban_ip/returns/properties/ip"]},
"group#96e15f9a983f719af0fc70f47437300e71930ac4226976358563f7e28b15ec44":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"96e15f9a983f719af0fc70f47437300e71930ac4226976358563f7e28b15ec44","unstructured":"yes","targets":["method_result:ban_ip#/methods/ban_ip/returns/properties/jail"]},
"group#a2b9f09c89eb60233eb9e77771f55e301488467bca5ea121fedd2aa3b294223d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"infrastructure","ip":[10,990],"pii":[160,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a2b9f09c89eb60233eb9e77771f55e301488467bca5ea121fedd2aa3b294223d","unstructured":"unresolved","targets":["method_input:get_jail_status#/methods/get_jail_status/args"]},
"group#975f315b458996af3fb07010e5dbaf3e7b1942a84de6fed9293c9de2cc2c5a94":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"code_schema","ip":[10,990],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"975f315b458996af3fb07010e5dbaf3e7b1942a84de6fed9293c9de2cc2c5a94","unstructured":"no","targets":["method_input:get_jail_status#/methods/get_jail_status/args/additionalProperties"]},
"group#e1eca61c3bdead0bcecd56ee257cb5dbbfd4c09ca886dd51a695e87efea176b2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"infrastructure","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e1eca61c3bdead0bcecd56ee257cb5dbbfd4c09ca886dd51a695e87efea176b2","unstructured":"yes","targets":["method_input:get_jail_status#/methods/get_jail_status/args/properties/jail"]},
"group#42dd5b77184c0473fd590b48c446cd2ade0988ad0949ef1aeb9181fff9fa6fe3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"infrastructure","ip":[10,990],"pii":[480,530]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"42dd5b77184c0473fd590b48c446cd2ade0988ad0949ef1aeb9181fff9fa6fe3","unstructured":"yes","targets":["method_result:get_jail_status#/methods/get_jail_status/returns"]},
"group#b540cd14b704d53ce82e3a49a21a669bd503909ff21fb5c7e5fdbe8514f0c4fb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"structural_metadata","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b540cd14b704d53ce82e3a49a21a669bd503909ff21fb5c7e5fdbe8514f0c4fb","unstructured":"yes","targets":["method_result:get_jail_status#/methods/get_jail_status/returns/$defs/MonitorSourceKind"]},
"group#10bd565c57f4ffaee9049923e3aad573a2254837eef03096b769f9da2c6e9f87":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"infrastructure","ip":[0,1000],"pii":[560,510]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"10bd565c57f4ffaee9049923e3aad573a2254837eef03096b769f9da2c6e9f87","unstructured":"yes","targets":["method_result:get_jail_status#/methods/get_jail_status/returns/properties/banned_ips"]},
"group#4fc1186507e0950745404a3fce29516c34823bce3206785c1877a997fb6496ef":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"infrastructure","ip":[0,1000],"pii":[520,490]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4fc1186507e0950745404a3fce29516c34823bce3206785c1877a997fb6496ef","unstructured":"yes","targets":["method_result:get_jail_status#/methods/get_jail_status/returns/properties/banned_ips/items"]},
"group#f090542bcb2a2ebd69cd717a47e7263aacb4df955582ea3cf6691d51ff0841cd":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f090542bcb2a2ebd69cd717a47e7263aacb4df955582ea3cf6691d51ff0841cd","unstructured":"no","targets":["method_result:get_jail_status#/methods/get_jail_status/returns/properties/currently_banned"]},
"group#b65c8b9e9ad3e3ab999b7d63b965504e2aeec07de5765540893e0cc658723125":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b65c8b9e9ad3e3ab999b7d63b965504e2aeec07de5765540893e0cc658723125","unstructured":"no","targets":["method_result:get_jail_status#/methods/get_jail_status/returns/properties/currently_failed"]},
"group#2b54c2adf92d9fa004710f1b736d641db2d36ecec4055c5a63f9758f187f9848":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2b54c2adf92d9fa004710f1b736d641db2d36ecec4055c5a63f9758f187f9848","unstructured":"yes","targets":["method_result:get_jail_status#/methods/get_jail_status/returns/properties/jail"]},
"group#312ee8729016ed6be718cbbe322bfcbbe243253bd5c218db62bd49b2a475b414":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[10,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"312ee8729016ed6be718cbbe322bfcbbe243253bd5c218db62bd49b2a475b414","unstructured":"no","targets":["method_result:get_jail_status#/methods/get_jail_status/returns/properties/monitor_source_kind"]},
"group#702be1e22e99d3582162e2afefb0eb10278151a2ff095a015846ec67e5e158d1":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[10,1000],"pii":[330,690]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"702be1e22e99d3582162e2afefb0eb10278151a2ff095a015846ec67e5e158d1","unstructured":"yes","targets":["method_result:get_jail_status#/methods/get_jail_status/returns/properties/monitored_sources"]},
"group#c6f8a08e4cecd2692b206b64282f03f3aee79f58f539c41042bb832554785783":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[10,990],"pii":[480,510]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c6f8a08e4cecd2692b206b64282f03f3aee79f58f539c41042bb832554785783","unstructured":"yes","targets":["method_result:get_jail_status#/methods/get_jail_status/returns/properties/monitored_sources/items"]},
"group#f096bbb9910bfaef348392d5457bc02bc01b4916275e5521be31133c98b48a92":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"f096bbb9910bfaef348392d5457bc02bc01b4916275e5521be31133c98b48a92","unstructured":"no","targets":["method_result:get_jail_status#/methods/get_jail_status/returns/properties/total_banned"]},
"group#3e9b2fedec107745921c233a8b2f65cd1cf717133efc5d3bd87e4284222d3658":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"3e9b2fedec107745921c233a8b2f65cd1cf717133efc5d3bd87e4284222d3658","unstructured":"no","targets":["method_result:get_jail_status#/methods/get_jail_status/returns/properties/total_failed"]},
"group#abbde3035136124a69ee9560e9f6a81762784715bbdef11c390648841643e8d9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"structural_metadata","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"abbde3035136124a69ee9560e9f6a81762784715bbdef11c390648841643e8d9","unstructured":"unresolved","targets":["method_input:reload#/methods/reload/args"]},
"group#a4bed9e3efe0e1de121e965498cca0e0e5ac81809ece8cf1d1b66ad58a135a8b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"structural_metadata","ip":[10,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a4bed9e3efe0e1de121e965498cca0e0e5ac81809ece8cf1d1b66ad58a135a8b","unstructured":"yes","targets":["method_result:reload#/methods/reload/returns"]},
"group#0f5cd3cf169f5baca94f6091860ba2c01df404019499fc7da04c058961c01d0b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"0f5cd3cf169f5baca94f6091860ba2c01df404019499fc7da04c058961c01d0b","unstructured":"no","targets":["method_result:reload#/methods/reload/returns/properties/reloaded"]},
"group#439cf4248c667b80ecaf9be82c49fd2e7c15bdac4eaa9f2f713e3c33d8c89456":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"infrastructure","ip":[10,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"439cf4248c667b80ecaf9be82c49fd2e7c15bdac4eaa9f2f713e3c33d8c89456","unstructured":"yes","targets":["method_result:reload#/methods/reload/returns/properties/scope"]},
"group#85f0f505016cf4669c7622163ccc0e8296e79741468bcf31766a6311fe3bef8d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"infrastructure","ip":[10,990],"pii":[340,660]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"85f0f505016cf4669c7622163ccc0e8296e79741468bcf31766a6311fe3bef8d","unstructured":"unresolved","targets":["method_input:unban_ip#/methods/unban_ip/args"]},
"group#290e3981487597fa8cc0f4c77bdda35e96bcfd31eb815c866a217b33a5ca231c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"code_schema","ip":[20,980],"pii":[200,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"290e3981487597fa8cc0f4c77bdda35e96bcfd31eb815c866a217b33a5ca231c","unstructured":"no","targets":["method_input:unban_ip#/methods/unban_ip/args/additionalProperties"]},
"group#533d5699d622a7077d57436cb79b6641910cbfa753c61d96407ede7be0240058":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[0,1000],"pii":[780,600]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"533d5699d622a7077d57436cb79b6641910cbfa753c61d96407ede7be0240058","unstructured":"yes","targets":["method_input:unban_ip#/methods/unban_ip/args/properties/ip"]},
"group#a51e3d2b0c183da8012b7c512db3f9c9dfd82ed5e1dfd964d67d87e9d26b1978":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"infrastructure","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a51e3d2b0c183da8012b7c512db3f9c9dfd82ed5e1dfd964d67d87e9d26b1978","unstructured":"yes","targets":["method_input:unban_ip#/methods/unban_ip/args/properties/jail"]},
"group#b0e87636ec45fa5cc57864b64855877a2871315c49b9e7e89141419d7c8a331a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"code_schema","ip":[10,990],"pii":[370,630]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b0e87636ec45fa5cc57864b64855877a2871315c49b9e7e89141419d7c8a331a","unstructured":"yes","targets":["method_result:unban_ip#/methods/unban_ip/returns"]},
"group#16b25b09a5aee80952f0306561f66c3188585911da5c5d13652aaaf13a0d33ce":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[0,1000],"pii":[690,570]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"16b25b09a5aee80952f0306561f66c3188585911da5c5d13652aaaf13a0d33ce","unstructured":"yes","targets":["method_result:unban_ip#/methods/unban_ip/returns/properties/ip"]},
"group#d15cdd799567e8943854a01e75d6d559be0bb9bd94b661d161114194bfbef79d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d15cdd799567e8943854a01e75d6d559be0bb9bd94b661d161114194bfbef79d","unstructured":"yes","targets":["method_result:unban_ip#/methods/unban_ip/returns/properties/jail"]}
}"####,
    }
}
// End source-owned Jev field context.
