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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"bdbd4a33a60fecd322a982880ebe5f64f4734edeb301bdc045363c4d89b3845f","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ pub enabled: bool,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_756866b158162bf4308d6a82_structured-v3_4","chunk_sha256":"c4448fce6954fe55dd23557a0bf173071b63017f890982846d25bd9b86af225d","source_sha256":"867fc4e8c0609089daccb9e2c2dc04e84e394cea1c1512dcb1b0ecdb3a7da75d","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/SECURITY.md","version_id":"ver_756866b158162bf4308d6a82"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"f3199e2786f684517e46bbd117bd035edd3ecbfc14f5305afb6f000706b644a8","st":[31,1000,3],"unstructured":"yes","semantic_type_hint":"ip_address"} */ /// Literal local IP address; host names are not accepted for binding.
    pub bind_address: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_ffff43f05a7a24624fecd1f3_structured-v3_3","chunk_sha256":"266fd72fcd8f9e88a78bda6dbef7b6b0e93289ba01fe808d18d568676ff2db38","source_sha256":"ce95b3b3ea8de87c020ad4a91075241f6f863a77afe212ee828009830d6042d1","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_component_schema.json","version_id":"ver_ffff43f05a7a24624fecd1f3"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"87df5e22bfaae1eb6495154d8290d50b3a8e71db39eb648121be9e2e583fa006","st":[50,1000,3],"unstructured":"no","semantic_type_hint":"port_number"} */ #[schemars(range(min = 1, max = 65535))]
    pub port: u16,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[90,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"e509f7b921d71763c485c2481be8ce255971544ed0451da3312cce304df39e68","st":[31,720,3],"unstructured":"yes","semantic_type_hint":"ip_address"} */ /// Fixed literal IP:port destination (IPv6 uses brackets).
    pub upstream: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProxyStatus {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[10,990],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f11bc90682db0010bbb81ac725457d967aa486450235f5651312f19239f0c7dd","st":[59,590,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub config: ProxyConfig,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"d4960436dab7a5f05d02fc3a1ef9d771481e8da3aedb865d5750830c6f13bf9f","st":[1,910,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ pub running: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[100,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ad6ffa827c4b2a32390399b6d5b5157786aa8443679f308727a3527d2cf0770c","st":[31,640,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub bound_address: Option<String>,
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
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_501fd17bf51db5d87b4098e1_structured-v2_1534","chunk_sha256":"e7870088c6156e509a7a7deb037db712221670b44d1c80cf85c24f9e93209537","source_sha256":"315eab4d8dab69940b20f818f476416be8b990eb18233a0e761b3126a53da626","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_501fd17bf51db5d87b4098e1"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"5f7d64a4acb5648c15872c15c1cfde9b5bb78c1d125ff7e7acd8ef73145fa04b","st":[50,1000,3],"unstructured":"no","semantic_type_hint":"port_number"} */ /// Port to bind to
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
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_12dd515a3c8580167b322aff_structured-v3_2","chunk_sha256":"9ddde483c6303dceea812adf3e05579fff91d2430b50c6d4aead581d9ecc9d48","source_sha256":"7dd6adfa9f076fe3038a42160de1b0d8cee247823ca67ead2706acbff29dc490","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/cm/cm-7.md","version_id":"ver_12dd515a3c8580167b322aff"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"99483bee72d91761b6982cb5ed8b89093cba9a4c90029c259c3776d9d2aaf930","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// Enable/disable the proxy
    pub enabled: Option<bool>,
    pub bind_address: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_a4bf287e6c75ef47a792e631_structured-v2_2866","chunk_sha256":"e7870088c6156e509a7a7deb037db712221670b44d1c80cf85c24f9e93209537","source_sha256":"9324021d5d88aeb4ba8f52dd225321bbc64ccc52af0270f9c1b26f1be18ed8ea","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_a4bf287e6c75ef47a792e631"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"9efd121511dc56deae4e05b5e685b02d04e9b9f968a61d43b196a481f73a3d71","st":[50,1000,3],"unstructured":"no","semantic_type_hint":"port_number"} */ /// Port number
    pub port: Option<u16>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_35f5eb891275eba8d69849ee_structured-v2_4389","chunk_sha256":"0c3faec7cf632e353f7164c7187dc62ddaf560df3c5f079ef3bb090b1d24d534","source_sha256":"9ada1f640b91072b96ffed1fd469cbef62fab4a4b53817088c603c2a7111f6ff","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_35f5eb891275eba8d69849ee"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"ad13821bddb54ae78bfdffa1e0006703600d1baa00a76c0f36ba3926f7a63c01","st":[31,700,3],"unstructured":"yes","semantic_type_hint":"ip_address"} */ /// Fixed literal upstream IP:port; no URL credentials or request-time destination.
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
        annotations_json: r####"{
"group#bdbd4a33a60fecd322a982880ebe5f64f4734edeb301bdc045363c4d89b3845f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"bdbd4a33a60fecd322a982880ebe5f64f4734edeb301bdc045363c4d89b3845f","st":[1,1000,3],"unstructured":"no","targets":["method_result:configure#/methods/configure/returns/$defs/ProxyConfig/properties/enabled","method_result:start_proxy#/methods/start_proxy/returns/$defs/ProxyConfig/properties/enabled","method_result:stop_proxy#/methods/stop_proxy/returns/$defs/ProxyConfig/properties/enabled","state#/fields/proxies/field_type/json_schema/$defs/ProxyConfig/properties/enabled"]},
"group#f3199e2786f684517e46bbd117bd035edd3ecbfc14f5305afb6f000706b644a8":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_756866b158162bf4308d6a82_structured-v3_4","chunk_sha256":"c4448fce6954fe55dd23557a0bf173071b63017f890982846d25bd9b86af225d","source_sha256":"867fc4e8c0609089daccb9e2c2dc04e84e394cea1c1512dcb1b0ecdb3a7da75d","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/SECURITY.md","version_id":"ver_756866b158162bf4308d6a82"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"f3199e2786f684517e46bbd117bd035edd3ecbfc14f5305afb6f000706b644a8","st":[31,1000,3],"unstructured":"yes","targets":["method_result:configure#/methods/configure/returns/$defs/ProxyConfig/properties/bind_address","method_result:start_proxy#/methods/start_proxy/returns/$defs/ProxyConfig/properties/bind_address","method_result:stop_proxy#/methods/stop_proxy/returns/$defs/ProxyConfig/properties/bind_address","state#/fields/proxies/field_type/json_schema/$defs/ProxyConfig/properties/bind_address"]},
"group#87df5e22bfaae1eb6495154d8290d50b3a8e71db39eb648121be9e2e583fa006":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_ffff43f05a7a24624fecd1f3_structured-v3_3","chunk_sha256":"266fd72fcd8f9e88a78bda6dbef7b6b0e93289ba01fe808d18d568676ff2db38","source_sha256":"ce95b3b3ea8de87c020ad4a91075241f6f863a77afe212ee828009830d6042d1","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_component_schema.json","version_id":"ver_ffff43f05a7a24624fecd1f3"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"87df5e22bfaae1eb6495154d8290d50b3a8e71db39eb648121be9e2e583fa006","st":[50,1000,3],"unstructured":"no","targets":["method_result:configure#/methods/configure/returns/$defs/ProxyConfig/properties/port","method_result:start_proxy#/methods/start_proxy/returns/$defs/ProxyConfig/properties/port","method_result:stop_proxy#/methods/stop_proxy/returns/$defs/ProxyConfig/properties/port","state#/fields/proxies/field_type/json_schema/$defs/ProxyConfig/properties/port"]},
"group#e509f7b921d71763c485c2481be8ce255971544ed0451da3312cce304df39e68":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[90,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"e509f7b921d71763c485c2481be8ce255971544ed0451da3312cce304df39e68","st":[31,720,3],"unstructured":"yes","targets":["method_result:configure#/methods/configure/returns/$defs/ProxyConfig/properties/upstream","method_result:start_proxy#/methods/start_proxy/returns/$defs/ProxyConfig/properties/upstream","method_result:stop_proxy#/methods/stop_proxy/returns/$defs/ProxyConfig/properties/upstream","state#/fields/proxies/field_type/json_schema/$defs/ProxyConfig/properties/upstream"]},
"group#f11bc90682db0010bbb81ac725457d967aa486450235f5651312f19239f0c7dd":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[10,990],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f11bc90682db0010bbb81ac725457d967aa486450235f5651312f19239f0c7dd","st":[59,590,3],"unstructured":"yes","targets":["method_result:configure#/methods/configure/returns/$defs/ProxyStatus/properties/config","method_result:start_proxy#/methods/start_proxy/returns/$defs/ProxyStatus/properties/config","method_result:stop_proxy#/methods/stop_proxy/returns/$defs/ProxyStatus/properties/config","state#/fields/proxies/field_type/json_schema/$defs/ProxyStatus/properties/config"]},
"group#d4960436dab7a5f05d02fc3a1ef9d771481e8da3aedb865d5750830c6f13bf9f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"d4960436dab7a5f05d02fc3a1ef9d771481e8da3aedb865d5750830c6f13bf9f","st":[1,910,3],"unstructured":"no","targets":["method_result:configure#/methods/configure/returns/$defs/ProxyStatus/properties/running","method_result:start_proxy#/methods/start_proxy/returns/$defs/ProxyStatus/properties/running","method_result:stop_proxy#/methods/stop_proxy/returns/$defs/ProxyStatus/properties/running","state#/fields/proxies/field_type/json_schema/$defs/ProxyStatus/properties/running"]},
"group#ad6ffa827c4b2a32390399b6d5b5157786aa8443679f308727a3527d2cf0770c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[100,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ad6ffa827c4b2a32390399b6d5b5157786aa8443679f308727a3527d2cf0770c","st":[31,640,3],"unstructured":"yes","targets":["method_result:configure#/methods/configure/returns/$defs/ProxyStatus/properties/bound_address","method_result:start_proxy#/methods/start_proxy/returns/$defs/ProxyStatus/properties/bound_address","method_result:stop_proxy#/methods/stop_proxy/returns/$defs/ProxyStatus/properties/bound_address","state#/fields/proxies/field_type/json_schema/$defs/ProxyStatus/properties/bound_address"]},
"group#5f7d64a4acb5648c15872c15c1cfde9b5bb78c1d125ff7e7acd8ef73145fa04b":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_501fd17bf51db5d87b4098e1_structured-v2_1534","chunk_sha256":"e7870088c6156e509a7a7deb037db712221670b44d1c80cf85c24f9e93209537","source_sha256":"315eab4d8dab69940b20f818f476416be8b990eb18233a0e761b3126a53da626","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_501fd17bf51db5d87b4098e1"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"5f7d64a4acb5648c15872c15c1cfde9b5bb78c1d125ff7e7acd8ef73145fa04b","st":[50,1000,3],"unstructured":"no","targets":["method_input:start_proxy#/methods/start_proxy/args/properties/port"]},
"group#99483bee72d91761b6982cb5ed8b89093cba9a4c90029c259c3776d9d2aaf930":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_12dd515a3c8580167b322aff_structured-v3_2","chunk_sha256":"9ddde483c6303dceea812adf3e05579fff91d2430b50c6d4aead581d9ecc9d48","source_sha256":"7dd6adfa9f076fe3038a42160de1b0d8cee247823ca67ead2706acbff29dc490","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/cm/cm-7.md","version_id":"ver_12dd515a3c8580167b322aff"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"99483bee72d91761b6982cb5ed8b89093cba9a4c90029c259c3776d9d2aaf930","st":[1,1000,3],"unstructured":"no","targets":["method_input:configure#/methods/configure/args/properties/enabled"]},
"group#9efd121511dc56deae4e05b5e685b02d04e9b9f968a61d43b196a481f73a3d71":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_a4bf287e6c75ef47a792e631_structured-v2_2866","chunk_sha256":"e7870088c6156e509a7a7deb037db712221670b44d1c80cf85c24f9e93209537","source_sha256":"9324021d5d88aeb4ba8f52dd225321bbc64ccc52af0270f9c1b26f1be18ed8ea","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_a4bf287e6c75ef47a792e631"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"9efd121511dc56deae4e05b5e685b02d04e9b9f968a61d43b196a481f73a3d71","st":[50,1000,3],"unstructured":"no","targets":["method_input:configure#/methods/configure/args/properties/port"]},
"group#ad13821bddb54ae78bfdffa1e0006703600d1baa00a76c0f36ba3926f7a63c01":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_35f5eb891275eba8d69849ee_structured-v2_4389","chunk_sha256":"0c3faec7cf632e353f7164c7187dc62ddaf560df3c5f079ef3bb090b1d24d534","source_sha256":"9ada1f640b91072b96ffed1fd469cbef62fab4a4b53817088c603c2a7111f6ff","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_35f5eb891275eba8d69849ee"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"ad13821bddb54ae78bfdffa1e0006703600d1baa00a76c0f36ba3926f7a63c01","st":[31,700,3],"unstructured":"yes","targets":["method_input:configure#/methods/configure/args/properties/upstream"]},
"group#0281819e328f743f207896df14cd12a1a709acd5162a4577ea79ebacdc48f675":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"infrastructure","ip":[20,980],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0281819e328f743f207896df14cd12a1a709acd5162a4577ea79ebacdc48f675","st":[59,370,3],"unstructured":"yes","targets":["state#/fields/proxies"]},
"group#ad4d0e949354b3ed1e4fa388838712077acc1d4bf90ea54dc7bbdff51736564a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"code_schema","ip":[60,940],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ad4d0e949354b3ed1e4fa388838712077acc1d4bf90ea54dc7bbdff51736564a","st":[65,570,3],"unstructured":"unresolved","targets":["state#/fields/proxies/field_type/json_schema"]},
"group#9c3a50c3b10c375f83eb199d79836ea136097fed67177f86f92f369b8850d61f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"code_schema","ip":[20,980],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"9c3a50c3b10c375f83eb199d79836ea136097fed67177f86f92f369b8850d61f","st":[65,870,3],"unstructured":"unresolved","targets":["method_result:configure#/methods/configure/returns/$defs/ProxyConfig","method_result:start_proxy#/methods/start_proxy/returns/$defs/ProxyConfig","method_result:stop_proxy#/methods/stop_proxy/returns/$defs/ProxyConfig","state#/fields/proxies/field_type/json_schema/$defs/ProxyConfig"]},
"group#08bf36a4caf97327100b0931ff083b378c6cbbb4132686ad7dc18a234062f205":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"code_schema","ip":[20,980],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"08bf36a4caf97327100b0931ff083b378c6cbbb4132686ad7dc18a234062f205","st":[58,1000,2],"unstructured":"no","targets":["method_result:configure#/methods/configure/returns/$defs/ProxyConfig/additionalProperties","method_result:start_proxy#/methods/start_proxy/returns/$defs/ProxyConfig/additionalProperties","method_result:stop_proxy#/methods/stop_proxy/returns/$defs/ProxyConfig/additionalProperties","state#/fields/proxies/field_type/json_schema/$defs/ProxyConfig/additionalProperties"]},
"group#f6a31f6c10cfa0b37adce98732ae15c7f5689ebb33be24a84d861dbc52203110":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"code_schema","ip":[20,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"f6a31f6c10cfa0b37adce98732ae15c7f5689ebb33be24a84d861dbc52203110","st":[65,780,3],"unstructured":"unresolved","targets":["method_result:configure#/methods/configure/returns/$defs/ProxyStatus","method_result:start_proxy#/methods/start_proxy/returns/$defs/ProxyStatus","method_result:stop_proxy#/methods/stop_proxy/returns/$defs/ProxyStatus","state#/fields/proxies/field_type/json_schema/$defs/ProxyStatus"]},
"group#adc648b52bad3cd2c99a5e259a359122fdab44f8ed8e9f690695185dc3404fa6":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"code_schema","ip":[20,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"adc648b52bad3cd2c99a5e259a359122fdab44f8ed8e9f690695185dc3404fa6","st":[58,1000,2],"unstructured":"no","targets":["method_result:configure#/methods/configure/returns/$defs/ProxyStatus/additionalProperties","method_result:start_proxy#/methods/start_proxy/returns/$defs/ProxyStatus/additionalProperties","method_result:stop_proxy#/methods/stop_proxy/returns/$defs/ProxyStatus/additionalProperties","state#/fields/proxies/field_type/json_schema/$defs/ProxyStatus/additionalProperties"]},
"group#147411f3e666795d844de07c4bc51c3e2fef095c904e86f3560d4f9fbde46f87":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"infrastructure","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"147411f3e666795d844de07c4bc51c3e2fef095c904e86f3560d4f9fbde46f87","st":[59,1000,2],"unstructured":"no","targets":["state#/fields/proxies/field_type/json_schema/additionalProperties"]},
"group#547736d2b6b2c1b750aef584c91f33a75a0be1fd2104acf2a923f3e874b18d98":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"structural_metadata","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"547736d2b6b2c1b750aef584c91f33a75a0be1fd2104acf2a923f3e874b18d98","st":[76,800,3],"unstructured":"no","targets":["state#/fields/revision"]},
"group#10ce819bd00c52d2ef1a51fd011b312a32736b5b17aa934f3f06d6f0727a856c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"infrastructure","ip":[20,980],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"10ce819bd00c52d2ef1a51fd011b312a32736b5b17aa934f3f06d6f0727a856c","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:configure#/methods/configure/args"]},
"group#337eec019e1bb4816f3cda98d4c92bb3a109044541aa39e01d102c343fec2d54":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"code_schema","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"337eec019e1bb4816f3cda98d4c92bb3a109044541aa39e01d102c343fec2d54","st":[58,1000,2],"unstructured":"no","targets":["method_input:configure#/methods/configure/args/additionalProperties"]},
"group#11352c755f761c368ab3e467df5446b9808b7b0d9737f809cf82444c5ce24218":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"infrastructure","ip":[10,990],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"11352c755f761c368ab3e467df5446b9808b7b0d9737f809cf82444c5ce24218","st":[31,340,3],"unstructured":"yes","targets":["method_input:configure#/methods/configure/args/properties/bind_address"]},
"group#0ff7c42d1eb2af9f5d45b76a80bd2446fe11dcbe158ea7c55f3227095ba95870":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"infrastructure","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0ff7c42d1eb2af9f5d45b76a80bd2446fe11dcbe158ea7c55f3227095ba95870","st":[76,800,3],"unstructured":"no","targets":["method_input:configure#/methods/configure/args/properties/expected_revision"]},
"group#99e29f47c5642da2ccac17bee67276e415a76662cd04c40db93ebecd9fdad748":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"infrastructure","ip":[20,990],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"99e29f47c5642da2ccac17bee67276e415a76662cd04c40db93ebecd9fdad748","st":[57,960,3],"unstructured":"yes","targets":["method_input:configure#/methods/configure/args/properties/name"]},
"group#1fad459795a620fc892a17034a91885525641361848e0b5b43216ee4680d0f24":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"infrastructure","ip":[20,980],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1fad459795a620fc892a17034a91885525641361848e0b5b43216ee4680d0f24","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:configure#/methods/configure/returns"]},
"group#fb926f8339c97adadb0131ec15a1936e566325ce7e169add96dcc48155709b5e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"code_schema","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"fb926f8339c97adadb0131ec15a1936e566325ce7e169add96dcc48155709b5e","st":[58,1000,2],"unstructured":"no","targets":["method_result:configure#/methods/configure/returns/additionalProperties"]},
"group#a6f023ee9e6f0b5084ff0bca6f67b5cf8bc72288cd108e9b90ccaf639f6235df":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"infrastructure","ip":[30,970],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"a6f023ee9e6f0b5084ff0bca6f67b5cf8bc72288cd108e9b90ccaf639f6235df","st":[57,930,3],"unstructured":"yes","targets":["method_result:configure#/methods/configure/returns/properties/name"]},
"group#13a0462f851e6e00bcc94e60a07cba343f411f58fe0784ae837fd50e07e2212b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"structural_metadata","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"13a0462f851e6e00bcc94e60a07cba343f411f58fe0784ae837fd50e07e2212b","st":[76,700,3],"unstructured":"no","targets":["method_result:configure#/methods/configure/returns/properties/revision"]},
"group#1c97360c9dabecffe0e588c1b88acaed28994a32597b6a9aee7eee265ada6d0d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"1c97360c9dabecffe0e588c1b88acaed28994a32597b6a9aee7eee265ada6d0d","st":[64,960,1],"unstructured":"no","targets":["method_result:configure#/methods/configure/returns/properties/status"]},
"group#6404fd56c16465ef0c06b7ca197c772e1edeca6cc17e965dc8c5ea8bcfeebb35":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"infrastructure","ip":[20,980],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6404fd56c16465ef0c06b7ca197c772e1edeca6cc17e965dc8c5ea8bcfeebb35","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:start_proxy#/methods/start_proxy/args"]},
"group#c2e1003f03b53ea6ea59eefa639142cd367158c113eefc35fb95c1ac1c82ca7b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"code_schema","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c2e1003f03b53ea6ea59eefa639142cd367158c113eefc35fb95c1ac1c82ca7b","st":[58,1000,2],"unstructured":"no","targets":["method_input:start_proxy#/methods/start_proxy/args/additionalProperties"]},
"group#05c3b2da81b54368e75be36e19a5651dff8f52634e44a2fe849f3781daa76971":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"05c3b2da81b54368e75be36e19a5651dff8f52634e44a2fe849f3781daa76971","st":[76,690,3],"unstructured":"no","targets":["method_input:start_proxy#/methods/start_proxy/args/properties/expected_revision"]},
"group#6387e3dce56a6f2d020f01da432ca89dca9e7954a61778f218afc6ea11c59a5f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[20,980],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"6387e3dce56a6f2d020f01da432ca89dca9e7954a61778f218afc6ea11c59a5f","st":[57,970,3],"unstructured":"yes","targets":["method_input:start_proxy#/methods/start_proxy/args/properties/name"]},
"group#9ae4587b61b17cb6b3102927a5d1826ee0e05c6e9909fbf6d56b8b5a08ae14ed":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"code_schema","ip":[20,980],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9ae4587b61b17cb6b3102927a5d1826ee0e05c6e9909fbf6d56b8b5a08ae14ed","st":[65,1000,2],"unstructured":"no","targets":["method_result:start_proxy#/methods/start_proxy/returns"]},
"group#00cb83c760c9cf780bfddfeaa716e5eb79816f59a5d561103b7e331d2a329856":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_2cce6fbde62d2997efd282ad_structured-v3_28","chunk_sha256":"786a3e282618266a4a6e7bedfd1e2b9a4399d46e020d6c5a8e1f07367c1247ff","source_sha256":"4f9e277a177adbcca9527612ce450a33dc6096773fa229d413d801d196c61985","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_assessment-results_schema.json","version_id":"ver_2cce6fbde62d2997efd282ad"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"00cb83c760c9cf780bfddfeaa716e5eb79816f59a5d561103b7e331d2a329856","st":[58,1000,2],"unstructured":"no","targets":["method_result:start_proxy#/methods/start_proxy/returns/additionalProperties"]},
"group#dcc1cc1c3924ef129ee6cbc8b1b9bc8fc31c22a01c0e4235bb33e7b3103220d6":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"infrastructure","ip":[30,970],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"dcc1cc1c3924ef129ee6cbc8b1b9bc8fc31c22a01c0e4235bb33e7b3103220d6","st":[57,960,3],"unstructured":"yes","targets":["method_result:start_proxy#/methods/start_proxy/returns/properties/name"]},
"group#c7d26b45e9a5ac014cbb367991a34216baed384fc6d6fff5b95f9a6779eab488":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c7d26b45e9a5ac014cbb367991a34216baed384fc6d6fff5b95f9a6779eab488","st":[76,720,3],"unstructured":"no","targets":["method_result:start_proxy#/methods/start_proxy/returns/properties/revision"]},
"group#e6d9515076137cd1c91d5454d689b36a75a4573aed2c18ec092ede07ff3fb25f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"e6d9515076137cd1c91d5454d689b36a75a4573aed2c18ec092ede07ff3fb25f","st":[64,960,1],"unstructured":"no","targets":["method_result:start_proxy#/methods/start_proxy/returns/properties/status"]},
"group#245ee6544c1eb3ff3f5819e1b3ee72fb51b0bddb1e4fe75916bcc7f25eb10cad":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"code_schema","ip":[20,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"245ee6544c1eb3ff3f5819e1b3ee72fb51b0bddb1e4fe75916bcc7f25eb10cad","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:stop_proxy#/methods/stop_proxy/args"]},
"group#2fb7c721ec4764e13da2f5b67e9f3413389de8ef43ea1b2631ecbe465777ad0c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"code_schema","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2fb7c721ec4764e13da2f5b67e9f3413389de8ef43ea1b2631ecbe465777ad0c","st":[58,1000,2],"unstructured":"no","targets":["method_input:stop_proxy#/methods/stop_proxy/args/additionalProperties"]},
"group#ea7e98eba8297c04ea96e139e8c54d6623e862c9a46f21240784a1c43ff24259":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ea7e98eba8297c04ea96e139e8c54d6623e862c9a46f21240784a1c43ff24259","st":[76,730,3],"unstructured":"no","targets":["method_input:stop_proxy#/methods/stop_proxy/args/properties/expected_revision"]},
"group#8eebc0e989833cb4f8a2d213a4105f41b9fb96e9a82ea3f34723f9b331654e23":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[30,980],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8eebc0e989833cb4f8a2d213a4105f41b9fb96e9a82ea3f34723f9b331654e23","st":[57,960,3],"unstructured":"yes","targets":["method_input:stop_proxy#/methods/stop_proxy/args/properties/name"]},
"group#2d79f1a438874312243454cfd6c772d1d374cc976b0cbeb9fee37cd9dabbb183":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"code_schema","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2d79f1a438874312243454cfd6c772d1d374cc976b0cbeb9fee37cd9dabbb183","st":[65,1000,2],"unstructured":"yes","targets":["method_result:stop_proxy#/methods/stop_proxy/returns"]},
"group#e0113de58b4c2d8a8e56badfc946d07bfb00b89e37ba76ee0c305c74885bfdaf":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"code_schema","ip":[40,960],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e0113de58b4c2d8a8e56badfc946d07bfb00b89e37ba76ee0c305c74885bfdaf","st":[58,1000,2],"unstructured":"no","targets":["method_result:stop_proxy#/methods/stop_proxy/returns/additionalProperties"]},
"group#4658ee78e34263d33db8cc6d6c4e885f4ef309b23f6a7df5653f25cb596b4ee4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[20,980],"pii":[150,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4658ee78e34263d33db8cc6d6c4e885f4ef309b23f6a7df5653f25cb596b4ee4","st":[57,900,3],"unstructured":"yes","targets":["method_result:stop_proxy#/methods/stop_proxy/returns/properties/name"]},
"group#6ee8237d8cd36dca432ada62feb637b8876dc847168d9d4b5865fcfa73650788":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6ee8237d8cd36dca432ada62feb637b8876dc847168d9d4b5865fcfa73650788","st":[76,690,3],"unstructured":"no","targets":["method_result:stop_proxy#/methods/stop_proxy/returns/properties/revision"]},
"group#88fe32492cf962a7af0dd3b3b2c3bd37e9a58575f92c77fccac4fed6f3878af5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"88fe32492cf962a7af0dd3b3b2c3bd37e9a58575f92c77fccac4fed6f3878af5","st":[64,960,1],"unstructured":"unresolved","targets":["method_result:stop_proxy#/methods/stop_proxy/returns/properties/status"]}
}"####,
    }
}
// End source-owned Jev field context.
