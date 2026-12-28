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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1338a67b1ac03a61f1fd5c4caaeda2ab76e95601a77eab91dc6abc49c75bca7f","st":[8,1000,3],"unstructured":"no","semantic_type_hint":"count"} */ /// Number of bans the daemon reports it applied.
    pub affected: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct UnbanIpOutput {
    pub jail: String,
    pub ip: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"86a2e68f59e1c0ee1e5bf738ecb632edd76fcf3863c462cbc47d7dd631d01fba","st":[8,1000,3],"unstructured":"no","semantic_type_hint":"count"} */ /// Number of bans the daemon reports it removed.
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
"group#1338a67b1ac03a61f1fd5c4caaeda2ab76e95601a77eab91dc6abc49c75bca7f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1338a67b1ac03a61f1fd5c4caaeda2ab76e95601a77eab91dc6abc49c75bca7f","st":[8,1000,3],"unstructured":"no","targets":["method_result:ban_ip#/methods/ban_ip/returns/properties/affected"]},
"group#86a2e68f59e1c0ee1e5bf738ecb632edd76fcf3863c462cbc47d7dd631d01fba":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"86a2e68f59e1c0ee1e5bf738ecb632edd76fcf3863c462cbc47d7dd631d01fba","st":[8,1000,3],"unstructured":"no","targets":["method_result:unban_ip#/methods/unban_ip/returns/properties/affected"]},
"group#da049bcb7bde9c741308f24b619f9c9941589099386c8c21cdbf846e8fe98216":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[130,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"da049bcb7bde9c741308f24b619f9c9941589099386c8c21cdbf846e8fe98216","st":[3,1000,3],"unstructured":"yes","targets":["state#/fields/jails"]},
"group#ebf3a14e8db879f8b08bdff9af330b23dcdcce727930cc3f00249a36535bc452":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[0,1000],"pii":[310,690]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ebf3a14e8db879f8b08bdff9af330b23dcdcce727930cc3f00249a36535bc452","st":[3,720,3],"unstructured":"yes","targets":["state#/fields/jails/field_type/array"]},
"group#433f0b0375f377edf1798c627ca0d763abf6cc1732c7b939ad8c3d8450ddb5ad":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[480,540]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"433f0b0375f377edf1798c627ca0d763abf6cc1732c7b939ad8c3d8450ddb5ad","st":[3,910,3],"unstructured":"yes","targets":["state#/fields/jails/field_type/array/object/banned_ips"]},
"group#0cd98297aea4f702293d345126a0f3b94f23a9fa05255f2ca797f2aa94521ab2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[0,1000],"pii":[450,550]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0cd98297aea4f702293d345126a0f3b94f23a9fa05255f2ca797f2aa94521ab2","st":[31,940,3],"unstructured":"yes","targets":["state#/fields/jails/field_type/array/object/banned_ips/field_type/array"]},
"group#d2b0134b4968c5b933881b30d2c691f3994ca57ae9ebb7b67e6b33d7cbef0da6":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[40,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d2b0134b4968c5b933881b30d2c691f3994ca57ae9ebb7b67e6b33d7cbef0da6","st":[8,980,3],"unstructured":"no","targets":["state#/fields/jails/field_type/array/object/currently_banned"]},
"group#f013030e09a2ed514a1dc40c347792769417292b19c1f2b0172e58f65069a3b8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f013030e09a2ed514a1dc40c347792769417292b19c1f2b0172e58f65069a3b8","st":[8,890,3],"unstructured":"no","targets":["state#/fields/jails/field_type/array/object/currently_failed"]},
"group#006bd5d704668381302e2adc194d691feca0dcf9a250c2412597cd43e62e1855":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[40,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"006bd5d704668381302e2adc194d691feca0dcf9a250c2412597cd43e62e1855","st":[57,920,3],"unstructured":"yes","targets":["state#/fields/jails/field_type/array/object/jail"]},
"group#2c81ab09a65e29dcfd5e77e23e35529991111cc5722c274868a61df3065b1a89":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2c81ab09a65e29dcfd5e77e23e35529991111cc5722c274868a61df3065b1a89","st":[19,930,3],"unstructured":"unresolved","targets":["state#/fields/jails/field_type/array/object/monitor_source_kind"]},
"group#7c62c7763bd21121dd50e0590f525e096ef9ad2739879722ea9accd996700c9c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[300,680]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7c62c7763bd21121dd50e0590f525e096ef9ad2739879722ea9accd996700c9c","st":[3,1000,3],"unstructured":"yes","targets":["state#/fields/jails/field_type/array/object/monitored_sources"]},
"group#7374f18c7e96f1f4bad5872c9de81fc2c2faa6ab01cbe881cc49c92d0dd31591":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[10,1000],"pii":[290,720]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7374f18c7e96f1f4bad5872c9de81fc2c2faa6ab01cbe881cc49c92d0dd31591","st":[66,500,3],"unstructured":"yes","targets":["state#/fields/jails/field_type/array/object/monitored_sources/field_type/array"]},
"group#cec7c00ca61bd36b584fe68a48c8ab0257eaa96df495aa62b1dbfdaef3be2abe":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cec7c00ca61bd36b584fe68a48c8ab0257eaa96df495aa62b1dbfdaef3be2abe","st":[8,950,3],"unstructured":"no","targets":["state#/fields/jails/field_type/array/object/total_banned"]},
"group#e9fe1f8d02011f46b7e5b0f6e5261ca16708fe4cf7d411c6141310b36a5bf29b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e9fe1f8d02011f46b7e5b0f6e5261ca16708fe4cf7d411c6141310b36a5bf29b","st":[8,900,3],"unstructured":"no","targets":["state#/fields/jails/field_type/array/object/total_failed"]},
"group#61972e2a0b3c07c7b58668a7d7b2ce581f9032ca60d0bd31a3b3af1efe274a4d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"infrastructure","ip":[10,990],"pii":[780,660]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"61972e2a0b3c07c7b58668a7d7b2ce581f9032ca60d0bd31a3b3af1efe274a4d","st":[65,1000,2],"unstructured":"yes","targets":["method_input:ban_ip#/methods/ban_ip/args"]},
"group#c7feaf9ab1acac3e07869b1be65846cb4f7a3c5a405a33c3ffafdbfcce0f83d8":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"code_schema","ip":[10,990],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c7feaf9ab1acac3e07869b1be65846cb4f7a3c5a405a33c3ffafdbfcce0f83d8","st":[58,1000,2],"unstructured":"no","targets":["method_input:ban_ip#/methods/ban_ip/args/additionalProperties"]},
"group#875f2f537970621642ae94b751178461131caaca4930a3154f8d8ca8bd57aaed":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[10,990],"pii":[680,580]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"875f2f537970621642ae94b751178461131caaca4930a3154f8d8ca8bd57aaed","st":[31,980,3],"unstructured":"yes","targets":["method_input:ban_ip#/methods/ban_ip/args/properties/ip"]},
"group#7797c8622eebe9cd23e3059b50414308a0b4ebc4d4aba1a223a8a61dbb93ef09":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7797c8622eebe9cd23e3059b50414308a0b4ebc4d4aba1a223a8a61dbb93ef09","st":[57,890,3],"unstructured":"yes","targets":["method_input:ban_ip#/methods/ban_ip/args/properties/jail"]},
"group#faf7ac54945d4e45fda5218377ddacf9ac5f25cda203915d97b21df253d96698":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"infrastructure","ip":[10,990],"pii":[600,530]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"faf7ac54945d4e45fda5218377ddacf9ac5f25cda203915d97b21df253d96698","st":[65,1000,2],"unstructured":"yes","targets":["method_result:ban_ip#/methods/ban_ip/returns"]},
"group#e3cbf21c813f24c4cdc77101613bfe161867005961ae9cffe3f1a557dbecdd3e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[10,1000],"pii":[600,510]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e3cbf21c813f24c4cdc77101613bfe161867005961ae9cffe3f1a557dbecdd3e","st":[31,990,3],"unstructured":"yes","targets":["method_result:ban_ip#/methods/ban_ip/returns/properties/ip"]},
"group#3f9f48aa678acec3ca3b59978bfa4e36cd88ada878b2590b4f4d85c6b39e80d2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3f9f48aa678acec3ca3b59978bfa4e36cd88ada878b2590b4f4d85c6b39e80d2","st":[57,900,3],"unstructured":"yes","targets":["method_result:ban_ip#/methods/ban_ip/returns/properties/jail"]},
"group#979cafd985efb7f91eaa2f3a63859e590f8e6d1d38de5a218a1050d2c0761458":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"infrastructure","ip":[10,990],"pii":[160,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"979cafd985efb7f91eaa2f3a63859e590f8e6d1d38de5a218a1050d2c0761458","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:get_jail_status#/methods/get_jail_status/args"]},
"group#1d3034d8dcaffb6d9b229c6558c9e8cbd2318a669a5faa8c81ad4c5b5db2e48c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"code_schema","ip":[10,990],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1d3034d8dcaffb6d9b229c6558c9e8cbd2318a669a5faa8c81ad4c5b5db2e48c","st":[58,1000,2],"unstructured":"no","targets":["method_input:get_jail_status#/methods/get_jail_status/args/additionalProperties"]},
"group#42d05bed761fe66053c1f498e00746e148f20731f8f56d450fa46e8e04c1963f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"infrastructure","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"42d05bed761fe66053c1f498e00746e148f20731f8f56d450fa46e8e04c1963f","st":[57,900,3],"unstructured":"yes","targets":["method_input:get_jail_status#/methods/get_jail_status/args/properties/jail"]},
"group#5852ace74679dfd51e9e1f017ce949f1276c1aa74245ae05a0999939c5585a28":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"infrastructure","ip":[10,990],"pii":[480,530]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5852ace74679dfd51e9e1f017ce949f1276c1aa74245ae05a0999939c5585a28","st":[65,1000,2],"unstructured":"yes","targets":["method_result:get_jail_status#/methods/get_jail_status/returns"]},
"group#ba2726eb7a07ea538f90e4f067d4d6dbffd144a0fb73a973980cbe7017f4bc75":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"structural_metadata","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ba2726eb7a07ea538f90e4f067d4d6dbffd144a0fb73a973980cbe7017f4bc75","st":[19,410,3],"unstructured":"yes","targets":["method_result:get_jail_status#/methods/get_jail_status/returns/$defs/MonitorSourceKind"]},
"group#0e967e11f75feed722e9beadb3605610fcb607653b9aea91cc5ea08bcd5d7927":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"infrastructure","ip":[0,1000],"pii":[560,510]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0e967e11f75feed722e9beadb3605610fcb607653b9aea91cc5ea08bcd5d7927","st":[3,770,3],"unstructured":"yes","targets":["method_result:get_jail_status#/methods/get_jail_status/returns/properties/banned_ips"]},
"group#6052a613e7c2de5d476d8fbacd01a161437a67a6fe76a0d2162c59f020a22093":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"infrastructure","ip":[0,1000],"pii":[520,490]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6052a613e7c2de5d476d8fbacd01a161437a67a6fe76a0d2162c59f020a22093","st":[31,970,3],"unstructured":"yes","targets":["method_result:get_jail_status#/methods/get_jail_status/returns/properties/banned_ips/items"]},
"group#a51dc6cab403affdbf63564fc56875c1c2b35db4db6d08966c6a2faf5744e41e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a51dc6cab403affdbf63564fc56875c1c2b35db4db6d08966c6a2faf5744e41e","st":[8,980,3],"unstructured":"no","targets":["method_result:get_jail_status#/methods/get_jail_status/returns/properties/currently_banned"]},
"group#a23f9dd02bc507a3df45ea547c2c8324678de9980b66ca12ee2c37706953b420":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a23f9dd02bc507a3df45ea547c2c8324678de9980b66ca12ee2c37706953b420","st":[8,920,3],"unstructured":"no","targets":["method_result:get_jail_status#/methods/get_jail_status/returns/properties/currently_failed"]},
"group#e94107190bd1bc93bc52a80b87012b44916ce7734a93528bc47348db5c6a7d97":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e94107190bd1bc93bc52a80b87012b44916ce7734a93528bc47348db5c6a7d97","st":[57,890,3],"unstructured":"yes","targets":["method_result:get_jail_status#/methods/get_jail_status/returns/properties/jail"]},
"group#9649fe1de44651c5b89ab9ac905d51308cb659240f89904c00c242457cee9ad4":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[10,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9649fe1de44651c5b89ab9ac905d51308cb659240f89904c00c242457cee9ad4","st":[19,780,3],"unstructured":"no","targets":["method_result:get_jail_status#/methods/get_jail_status/returns/properties/monitor_source_kind"]},
"group#8712ff56618b9b6fb150873eb7b0edf1482986abcb8ad9f2284313503cf3a126":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[10,1000],"pii":[330,690]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8712ff56618b9b6fb150873eb7b0edf1482986abcb8ad9f2284313503cf3a126","st":[3,990,3],"unstructured":"yes","targets":["method_result:get_jail_status#/methods/get_jail_status/returns/properties/monitored_sources"]},
"group#9671079623b4392c02ae5204bf9bf4cc8a1c6ef35de584b6cde15c46e6588211":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[10,990],"pii":[480,510]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9671079623b4392c02ae5204bf9bf4cc8a1c6ef35de584b6cde15c46e6588211","st":[66,280,3],"unstructured":"yes","targets":["method_result:get_jail_status#/methods/get_jail_status/returns/properties/monitored_sources/items"]},
"group#43ef6a1b638faf66357226534ed01f41bb1b8b97ea5430a89b117483fd2ff565":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"43ef6a1b638faf66357226534ed01f41bb1b8b97ea5430a89b117483fd2ff565","st":[8,900,3],"unstructured":"no","targets":["method_result:get_jail_status#/methods/get_jail_status/returns/properties/total_banned"]},
"group#76c905c4b1b1b924518b87a0403e753c9bc915db7e8a71f943705c05c81f1709":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"76c905c4b1b1b924518b87a0403e753c9bc915db7e8a71f943705c05c81f1709","st":[8,790,3],"unstructured":"no","targets":["method_result:get_jail_status#/methods/get_jail_status/returns/properties/total_failed"]},
"group#b5ddd861c71363dfe8af8eb76acaeba3814beabec183ca4d08ae3e50c05fb516":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"structural_metadata","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b5ddd861c71363dfe8af8eb76acaeba3814beabec183ca4d08ae3e50c05fb516","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:reload#/methods/reload/args"]},
"group#9c9c742494a53cdf69bc9d60a8216740e20dbe4bbdc2c352fe5c88f695cb45ef":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"structural_metadata","ip":[10,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9c9c742494a53cdf69bc9d60a8216740e20dbe4bbdc2c352fe5c88f695cb45ef","st":[65,1000,2],"unstructured":"yes","targets":["method_result:reload#/methods/reload/returns"]},
"group#fc34a131429891bdc6cab8cfac508553bb2693ec1e65cfb3e634f693df0bf9b2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"fc34a131429891bdc6cab8cfac508553bb2693ec1e65cfb3e634f693df0bf9b2","st":[1,1000,3],"unstructured":"no","targets":["method_result:reload#/methods/reload/returns/properties/reloaded"]},
"group#ce357e699699c8a184eb26d4d12d142ba1bb9ba4aa15134f1a2f7675c58a96f2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"infrastructure","ip":[10,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ce357e699699c8a184eb26d4d12d142ba1bb9ba4aa15134f1a2f7675c58a96f2","st":[66,540,3],"unstructured":"yes","targets":["method_result:reload#/methods/reload/returns/properties/scope"]},
"group#2ee754a3e2a44ab48248bc02bec2680a01eb832cd51a057660dd46036b846c26":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"infrastructure","ip":[10,990],"pii":[340,660]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2ee754a3e2a44ab48248bc02bec2680a01eb832cd51a057660dd46036b846c26","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:unban_ip#/methods/unban_ip/args"]},
"group#4997dd08d2e7416681d43f974f8f9ce48937962cfdf3d4b0503d33f117594fa3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"code_schema","ip":[20,980],"pii":[200,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4997dd08d2e7416681d43f974f8f9ce48937962cfdf3d4b0503d33f117594fa3","st":[58,1000,2],"unstructured":"no","targets":["method_input:unban_ip#/methods/unban_ip/args/additionalProperties"]},
"group#e818c48eba6840a611b4ba25551cd4208039f0d83edb2e111987aff211262606":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[0,1000],"pii":[780,600]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e818c48eba6840a611b4ba25551cd4208039f0d83edb2e111987aff211262606","st":[31,990,3],"unstructured":"yes","targets":["method_input:unban_ip#/methods/unban_ip/args/properties/ip"]},
"group#0c40ca310398b049684c8314090b82188bf44805856e7cdb989bc73a429e31a4":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"infrastructure","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0c40ca310398b049684c8314090b82188bf44805856e7cdb989bc73a429e31a4","st":[57,800,3],"unstructured":"yes","targets":["method_input:unban_ip#/methods/unban_ip/args/properties/jail"]},
"group#e5491eaefbd43e48d3b0863eaca729e230779b513aa36d1eeb3cbfa58b8da5c9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"code_schema","ip":[10,990],"pii":[370,630]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e5491eaefbd43e48d3b0863eaca729e230779b513aa36d1eeb3cbfa58b8da5c9","st":[65,1000,2],"unstructured":"yes","targets":["method_result:unban_ip#/methods/unban_ip/returns"]},
"group#b5feb20fcdff66f6d370ccfe9e6fab2f619818fd25f51fcd43cf681a9d049018":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[0,1000],"pii":[690,570]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b5feb20fcdff66f6d370ccfe9e6fab2f619818fd25f51fcd43cf681a9d049018","st":[31,990,3],"unstructured":"yes","targets":["method_result:unban_ip#/methods/unban_ip/returns/properties/ip"]},
"group#2ea4e7b09ef78018e67455a47cdc92d9d7d77a08b739693fbbe02625d8890628":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2ea4e7b09ef78018e67455a47cdc92d9d7d77a08b739693fbbe02625d8890628","st":[57,820,3],"unstructured":"yes","targets":["method_result:unban_ip#/methods/unban_ip/returns/properties/jail"]}
}"####,
    }
}
// End source-owned Jev field context.
