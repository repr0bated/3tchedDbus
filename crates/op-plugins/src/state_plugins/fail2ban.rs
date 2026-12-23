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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"56428f1b1b02811ad62c3724de3df5aab11f70ea8eb6b250069962f22cd7636f","st":[8,1000,3],"unstructured":"no","semantic_type_hint":"count"} */ /// Number of bans the daemon reports it applied.
    pub affected: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct UnbanIpOutput {
    pub jail: String,
    pub ip: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0feb96ebe022383e3559cb8dbc757e9c8c89c97572b3eee61a2af46226ab936b","st":[8,1000,3],"unstructured":"no","semantic_type_hint":"count"} */ /// Number of bans the daemon reports it removed.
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
"group#56428f1b1b02811ad62c3724de3df5aab11f70ea8eb6b250069962f22cd7636f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"56428f1b1b02811ad62c3724de3df5aab11f70ea8eb6b250069962f22cd7636f","st":[8,1000,3],"unstructured":"no","targets":["method_result:ban_ip#/methods/ban_ip/returns/properties/affected"]},
"group#0feb96ebe022383e3559cb8dbc757e9c8c89c97572b3eee61a2af46226ab936b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0feb96ebe022383e3559cb8dbc757e9c8c89c97572b3eee61a2af46226ab936b","st":[8,1000,3],"unstructured":"no","targets":["method_result:unban_ip#/methods/unban_ip/returns/properties/affected"]},
"group#0d31b1f79250e5b216e11869173b74410a1ebe3dcf80083ff209957e69d84c50":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[130,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0d31b1f79250e5b216e11869173b74410a1ebe3dcf80083ff209957e69d84c50","st":[3,1000,3],"unstructured":"yes","targets":["state#/fields/jails"]},
"group#fea4383c326fba3c9e9344d723b52c2f5f2bac1b21c6f4f1242823e9d9475e57":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[0,1000],"pii":[310,690]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"fea4383c326fba3c9e9344d723b52c2f5f2bac1b21c6f4f1242823e9d9475e57","st":[3,720,3],"unstructured":"yes","targets":["state#/fields/jails/field_type/array"]},
"group#f7f3eac469c8d52384cd01403af38170aea40d01fd051683e9e066503767af5b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[480,540]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f7f3eac469c8d52384cd01403af38170aea40d01fd051683e9e066503767af5b","st":[3,910,3],"unstructured":"yes","targets":["state#/fields/jails/field_type/array/object/banned_ips"]},
"group#aee148ea109989ac5e16eb0d72a01e212c94bfde7642bfa3cac917b5379cc19b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[0,1000],"pii":[450,550]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"aee148ea109989ac5e16eb0d72a01e212c94bfde7642bfa3cac917b5379cc19b","st":[31,940,3],"unstructured":"yes","targets":["state#/fields/jails/field_type/array/object/banned_ips/field_type/array"]},
"group#4bd3431875f966862f16de912d12b81532462303bc697159cec2c85a20e327c0":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[40,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4bd3431875f966862f16de912d12b81532462303bc697159cec2c85a20e327c0","st":[8,980,3],"unstructured":"no","targets":["state#/fields/jails/field_type/array/object/currently_banned"]},
"group#0ad109014fc21f41bca594466c41270c9e3903f33a716764541a839c99837b31":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0ad109014fc21f41bca594466c41270c9e3903f33a716764541a839c99837b31","st":[8,890,3],"unstructured":"no","targets":["state#/fields/jails/field_type/array/object/currently_failed"]},
"group#768041c9f67192b90eda7e0cfe6cbb6e1f79378a287fe66dc20c740b7dd0d55b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[40,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"768041c9f67192b90eda7e0cfe6cbb6e1f79378a287fe66dc20c740b7dd0d55b","st":[57,920,3],"unstructured":"yes","targets":["state#/fields/jails/field_type/array/object/jail"]},
"group#8d1015bacb7915594193b724041a826fa715238f60b0dd5dc540e44295636c86":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8d1015bacb7915594193b724041a826fa715238f60b0dd5dc540e44295636c86","st":[19,930,3],"unstructured":"unresolved","targets":["state#/fields/jails/field_type/array/object/monitor_source_kind"]},
"group#893557f93915958d20c186dd5d4406e92660bd329b75c31917ee54ef349610e8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[300,680]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"893557f93915958d20c186dd5d4406e92660bd329b75c31917ee54ef349610e8","st":[3,1000,3],"unstructured":"yes","targets":["state#/fields/jails/field_type/array/object/monitored_sources"]},
"group#87c19b4d889a05b9c76ffd0b3fee534f939f16f1fe671ef66b2d05d60f2ecca7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[10,1000],"pii":[290,720]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"87c19b4d889a05b9c76ffd0b3fee534f939f16f1fe671ef66b2d05d60f2ecca7","st":[66,500,3],"unstructured":"yes","targets":["state#/fields/jails/field_type/array/object/monitored_sources/field_type/array"]},
"group#9867d639e81f6704071513b99a1c0f87eca42b0370744efd3293d8cdcc04182c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9867d639e81f6704071513b99a1c0f87eca42b0370744efd3293d8cdcc04182c","st":[8,950,3],"unstructured":"no","targets":["state#/fields/jails/field_type/array/object/total_banned"]},
"group#ff5b5da3724a2f3713ad940d5c7630c2a56d983b5206ef9297038c8c3e2f99c9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ff5b5da3724a2f3713ad940d5c7630c2a56d983b5206ef9297038c8c3e2f99c9","st":[8,900,3],"unstructured":"no","targets":["state#/fields/jails/field_type/array/object/total_failed"]},
"group#33a464e9839c020af74adaab31995aaae45d47405659a44a067fd61f65eae36d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"infrastructure","ip":[10,990],"pii":[780,660]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"33a464e9839c020af74adaab31995aaae45d47405659a44a067fd61f65eae36d","st":[65,1000,2],"unstructured":"yes","targets":["method_input:ban_ip#/methods/ban_ip/args"]},
"group#84de2aa4c4bd1234a75384314407529f6461da0e0e188a0d1f6af45c81b16406":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"code_schema","ip":[10,990],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"84de2aa4c4bd1234a75384314407529f6461da0e0e188a0d1f6af45c81b16406","st":[58,1000,2],"unstructured":"no","targets":["method_input:ban_ip#/methods/ban_ip/args/additionalProperties"]},
"group#2017743e32bb0c165f3237ad4f507caa8fe4274cd545c387a592e496d0b4abe7":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[10,990],"pii":[680,580]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2017743e32bb0c165f3237ad4f507caa8fe4274cd545c387a592e496d0b4abe7","st":[31,980,3],"unstructured":"yes","targets":["method_input:ban_ip#/methods/ban_ip/args/properties/ip"]},
"group#98c2c226a44c7ed41b845d48c8052296ffa0cd62089a2194dae5f86ba1fd7dca":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"98c2c226a44c7ed41b845d48c8052296ffa0cd62089a2194dae5f86ba1fd7dca","st":[57,890,3],"unstructured":"yes","targets":["method_input:ban_ip#/methods/ban_ip/args/properties/jail"]},
"group#456254c7cfbbdf3f9914281b5c1b56063a47fbe1f973a1e78a4b1949100a2c06":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"infrastructure","ip":[10,990],"pii":[600,530]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"456254c7cfbbdf3f9914281b5c1b56063a47fbe1f973a1e78a4b1949100a2c06","st":[65,1000,2],"unstructured":"yes","targets":["method_result:ban_ip#/methods/ban_ip/returns"]},
"group#63fe522cb559ea83d72c78f57c3d162dedcfa2fc244e96dc7137af1ab39be4a0":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[10,1000],"pii":[600,510]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"63fe522cb559ea83d72c78f57c3d162dedcfa2fc244e96dc7137af1ab39be4a0","st":[31,990,3],"unstructured":"yes","targets":["method_result:ban_ip#/methods/ban_ip/returns/properties/ip"]},
"group#70c68484eb3abe770beec8467bdaa37a0aa60b2322b88787ca83f0a359782e03":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"70c68484eb3abe770beec8467bdaa37a0aa60b2322b88787ca83f0a359782e03","st":[57,900,3],"unstructured":"yes","targets":["method_result:ban_ip#/methods/ban_ip/returns/properties/jail"]},
"group#e5bdae0e08caf8d559cb59b3753a2bbdb0b82106717b9dc7ea05042246d269e0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"infrastructure","ip":[10,990],"pii":[160,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e5bdae0e08caf8d559cb59b3753a2bbdb0b82106717b9dc7ea05042246d269e0","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:get_jail_status#/methods/get_jail_status/args"]},
"group#c699408eb4c52aff2dc06d1ef5740327696955124586bacfd96b8bbce483be1c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"code_schema","ip":[10,990],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c699408eb4c52aff2dc06d1ef5740327696955124586bacfd96b8bbce483be1c","st":[58,1000,2],"unstructured":"no","targets":["method_input:get_jail_status#/methods/get_jail_status/args/additionalProperties"]},
"group#a8e0776d3f0aea3bf0816454af4899cb7f6428821a8dfd5aea32facff5cfb89a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"infrastructure","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a8e0776d3f0aea3bf0816454af4899cb7f6428821a8dfd5aea32facff5cfb89a","st":[57,900,3],"unstructured":"yes","targets":["method_input:get_jail_status#/methods/get_jail_status/args/properties/jail"]},
"group#d545dbd256da60deddfdeb4c6336e823a2ea147dab8b1dcfdfa464637c29ae36":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"infrastructure","ip":[10,990],"pii":[480,530]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d545dbd256da60deddfdeb4c6336e823a2ea147dab8b1dcfdfa464637c29ae36","st":[65,1000,2],"unstructured":"yes","targets":["method_result:get_jail_status#/methods/get_jail_status/returns"]},
"group#4666679dd6df127a0016d151f78c9db05100ab7dc93dc9cdb458409a2da0eb4e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"structural_metadata","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4666679dd6df127a0016d151f78c9db05100ab7dc93dc9cdb458409a2da0eb4e","st":[19,410,3],"unstructured":"yes","targets":["method_result:get_jail_status#/methods/get_jail_status/returns/$defs/MonitorSourceKind"]},
"group#b09906809491eeface19c6dcadeac0f7040df1c9a31a6ffd5348236a99744d32":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"infrastructure","ip":[0,1000],"pii":[560,510]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b09906809491eeface19c6dcadeac0f7040df1c9a31a6ffd5348236a99744d32","st":[3,770,3],"unstructured":"yes","targets":["method_result:get_jail_status#/methods/get_jail_status/returns/properties/banned_ips"]},
"group#eafc5e9ce207fba8d98ee127c0f46de259f0f8098831b9c2fc6fa161459ba298":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"infrastructure","ip":[0,1000],"pii":[520,490]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"eafc5e9ce207fba8d98ee127c0f46de259f0f8098831b9c2fc6fa161459ba298","st":[31,970,3],"unstructured":"yes","targets":["method_result:get_jail_status#/methods/get_jail_status/returns/properties/banned_ips/items"]},
"group#b3419c7dd414c2b62a3bc9eae3767bb2d836a04367b349e99145a018fc26f4bb":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b3419c7dd414c2b62a3bc9eae3767bb2d836a04367b349e99145a018fc26f4bb","st":[8,980,3],"unstructured":"no","targets":["method_result:get_jail_status#/methods/get_jail_status/returns/properties/currently_banned"]},
"group#5b2f98565f28bf1d1060b7bdbeb177a41edca2315d048ed9aa045055398ad35f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5b2f98565f28bf1d1060b7bdbeb177a41edca2315d048ed9aa045055398ad35f","st":[8,920,3],"unstructured":"no","targets":["method_result:get_jail_status#/methods/get_jail_status/returns/properties/currently_failed"]},
"group#facd67dc8b150524e50009e074571575bc1a099ab45b4292c9d3f9f658b7aed9":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"facd67dc8b150524e50009e074571575bc1a099ab45b4292c9d3f9f658b7aed9","st":[57,890,3],"unstructured":"yes","targets":["method_result:get_jail_status#/methods/get_jail_status/returns/properties/jail"]},
"group#3efdd78f1592015a47ee62263431d78b00c44f9cda3c1024bb780c80e45142cc":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[10,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3efdd78f1592015a47ee62263431d78b00c44f9cda3c1024bb780c80e45142cc","st":[19,780,3],"unstructured":"no","targets":["method_result:get_jail_status#/methods/get_jail_status/returns/properties/monitor_source_kind"]},
"group#67c8bf89f73f604001ee3df67042e1fa39954d58a5d6ff23a9f89e05def9c56b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[10,1000],"pii":[330,690]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"67c8bf89f73f604001ee3df67042e1fa39954d58a5d6ff23a9f89e05def9c56b","st":[3,990,3],"unstructured":"yes","targets":["method_result:get_jail_status#/methods/get_jail_status/returns/properties/monitored_sources"]},
"group#6eee3af4a22ad2a6ca6f465c47c60a624a712cae8e21cd137f8de1b401023abb":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[10,990],"pii":[480,510]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6eee3af4a22ad2a6ca6f465c47c60a624a712cae8e21cd137f8de1b401023abb","st":[66,280,3],"unstructured":"yes","targets":["method_result:get_jail_status#/methods/get_jail_status/returns/properties/monitored_sources/items"]},
"group#fe84f94a7915bb1689a17773a44e7af39d75feff505abeb9043bf80d86d7944a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"fe84f94a7915bb1689a17773a44e7af39d75feff505abeb9043bf80d86d7944a","st":[8,900,3],"unstructured":"no","targets":["method_result:get_jail_status#/methods/get_jail_status/returns/properties/total_banned"]},
"group#cde78603ab8277eb1bc661107d4476ef56c435dfc3ae6f11abdf8c60323e9af0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"cde78603ab8277eb1bc661107d4476ef56c435dfc3ae6f11abdf8c60323e9af0","st":[8,790,3],"unstructured":"no","targets":["method_result:get_jail_status#/methods/get_jail_status/returns/properties/total_failed"]},
"group#290f3f16e86dcf3f33675953e3053af012b40f4aba86f25d9bf37de5070eec5c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"structural_metadata","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"290f3f16e86dcf3f33675953e3053af012b40f4aba86f25d9bf37de5070eec5c","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:reload#/methods/reload/args"]},
"group#00d6fc4708f3023b466a8b9bccb7fe20b1fdeb12dbc339b7bb932be74917defa":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"structural_metadata","ip":[10,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"00d6fc4708f3023b466a8b9bccb7fe20b1fdeb12dbc339b7bb932be74917defa","st":[65,1000,2],"unstructured":"yes","targets":["method_result:reload#/methods/reload/returns"]},
"group#7b80d87cf7b571a5392ea076e6aba701ad24ad56773726700deb62d39e238cc8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"7b80d87cf7b571a5392ea076e6aba701ad24ad56773726700deb62d39e238cc8","st":[1,1000,3],"unstructured":"no","targets":["method_result:reload#/methods/reload/returns/properties/reloaded"]},
"group#139816dcd3b587eac649a0fa4f0ae1e47feb480a87a4093bde69c9f4422bd5a0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"infrastructure","ip":[10,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"139816dcd3b587eac649a0fa4f0ae1e47feb480a87a4093bde69c9f4422bd5a0","st":[66,540,3],"unstructured":"yes","targets":["method_result:reload#/methods/reload/returns/properties/scope"]},
"group#8f26ead8d257edf7efe5c5ed4a5bfeabbb3673e9e3ef7bda9d54f4b2e7d2163d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"infrastructure","ip":[10,990],"pii":[340,660]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8f26ead8d257edf7efe5c5ed4a5bfeabbb3673e9e3ef7bda9d54f4b2e7d2163d","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:unban_ip#/methods/unban_ip/args"]},
"group#3819f497cd6bd8ea8d47f886d61de83ddd7769b8de3e293fb5779ed236cdca3f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"code_schema","ip":[20,980],"pii":[200,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3819f497cd6bd8ea8d47f886d61de83ddd7769b8de3e293fb5779ed236cdca3f","st":[58,1000,2],"unstructured":"no","targets":["method_input:unban_ip#/methods/unban_ip/args/additionalProperties"]},
"group#dab0b87a8dbf09b755af78b6c14730d17b529b63c7b5bc1202a0e62bb8ea02f6":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[0,1000],"pii":[780,600]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dab0b87a8dbf09b755af78b6c14730d17b529b63c7b5bc1202a0e62bb8ea02f6","st":[31,990,3],"unstructured":"yes","targets":["method_input:unban_ip#/methods/unban_ip/args/properties/ip"]},
"group#a36ecd7eb9df1c115bfae2eab73a88c283a7f94bb8837c453de4ec509a40bab6":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"infrastructure","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a36ecd7eb9df1c115bfae2eab73a88c283a7f94bb8837c453de4ec509a40bab6","st":[57,800,3],"unstructured":"yes","targets":["method_input:unban_ip#/methods/unban_ip/args/properties/jail"]},
"group#e85ee2d42d6c2c988010b26d8db8d85ad474de81da8ad65d247415e3bd677cd0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"code_schema","ip":[10,990],"pii":[370,630]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e85ee2d42d6c2c988010b26d8db8d85ad474de81da8ad65d247415e3bd677cd0","st":[65,1000,2],"unstructured":"yes","targets":["method_result:unban_ip#/methods/unban_ip/returns"]},
"group#d0770e4153bf54de6d4d774d418a51ecce2ce50134c9170d145be07fcb286682":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[0,1000],"pii":[690,570]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d0770e4153bf54de6d4d774d418a51ecce2ce50134c9170d145be07fcb286682","st":[31,990,3],"unstructured":"yes","targets":["method_result:unban_ip#/methods/unban_ip/returns/properties/ip"]},
"group#f562ae1fc3096e8d31a4855fc83c71ed34b315e967df3772fec730c87959121c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f562ae1fc3096e8d31a4855fc83c71ed34b315e967df3772fec730c87959121c","st":[57,820,3],"unstructured":"yes","targets":["method_result:unban_ip#/methods/unban_ip/returns/properties/jail"]}
}"####,
    }
}
// End source-owned Jev field context.
