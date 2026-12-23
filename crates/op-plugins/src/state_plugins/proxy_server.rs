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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a3403124162eaa2a483ebd901a5fafc99bc1b9d30b7a14ab08e973fa01dcf5ed","unstructured":"no"} */ pub enabled: bool,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_756866b158162bf4308d6a82_structured-v3_4","chunk_sha256":"c4448fce6954fe55dd23557a0bf173071b63017f890982846d25bd9b86af225d","source_sha256":"867fc4e8c0609089daccb9e2c2dc04e84e394cea1c1512dcb1b0ecdb3a7da75d","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/SECURITY.md","version_id":"ver_756866b158162bf4308d6a82"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"2c22b45f0447e91f6448147f2de85d23146a0fbe5134053a7c041ecb1ba2b66e","unstructured":"yes"} */ /// Literal local IP address; host names are not accepted for binding.
    pub bind_address: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_ffff43f05a7a24624fecd1f3_structured-v3_3","chunk_sha256":"266fd72fcd8f9e88a78bda6dbef7b6b0e93289ba01fe808d18d568676ff2db38","source_sha256":"ce95b3b3ea8de87c020ad4a91075241f6f863a77afe212ee828009830d6042d1","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_component_schema.json","version_id":"ver_ffff43f05a7a24624fecd1f3"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"fbcd5470962ed2a8c3fa90a3807c725190521a0a6c3a3688dbac284ff85c91ab","unstructured":"no"} */ #[schemars(range(min = 1, max = 65535))]
    pub port: u16,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[90,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"47efa5780ae0a39dc9c5f8ad7508a99ca3a599634679f6625269303a405b7f8c","unstructured":"yes"} */ /// Fixed literal IP:port destination (IPv6 uses brackets).
    pub upstream: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProxyStatus {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[10,990],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f4d704eca0b56245789a982cd1e2be7b86bc28cc216b185b9fec61045ddcfd88","unstructured":"yes"} */ pub config: ProxyConfig,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"591bad2fb215a1b3efd98fd799dcb3194c20b4e6d2c45c3b5edce14b1d162a1d","unstructured":"no"} */ pub running: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[100,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f70eb3943103e12589440e2b48322964e8a4edeeaca69307b3e9b9642a91f24a","unstructured":"yes"} */ pub bound_address: Option<String>,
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
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_501fd17bf51db5d87b4098e1_structured-v2_1534","chunk_sha256":"e7870088c6156e509a7a7deb037db712221670b44d1c80cf85c24f9e93209537","source_sha256":"315eab4d8dab69940b20f818f476416be8b990eb18233a0e761b3126a53da626","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_501fd17bf51db5d87b4098e1"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"60efd6953e374a166941f11f8e79188bfc703c642b1d40a6c8f6f362bc0db536","unstructured":"no"} */ /// Port to bind to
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
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_12dd515a3c8580167b322aff_structured-v3_2","chunk_sha256":"9ddde483c6303dceea812adf3e05579fff91d2430b50c6d4aead581d9ecc9d48","source_sha256":"7dd6adfa9f076fe3038a42160de1b0d8cee247823ca67ead2706acbff29dc490","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/cm/cm-7.md","version_id":"ver_12dd515a3c8580167b322aff"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"2ade495f2973a0e572e27d4f76b0570ddec235bd67c552e20904c3ef1b6fd336","unstructured":"no"} */ /// Enable/disable the proxy
    pub enabled: Option<bool>,
    pub bind_address: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_a4bf287e6c75ef47a792e631_structured-v2_2866","chunk_sha256":"e7870088c6156e509a7a7deb037db712221670b44d1c80cf85c24f9e93209537","source_sha256":"9324021d5d88aeb4ba8f52dd225321bbc64ccc52af0270f9c1b26f1be18ed8ea","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_a4bf287e6c75ef47a792e631"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"096b5f12383d53c5357af8a6f3bb27a957c641cccc40f57f9af492824808e506","unstructured":"no"} */ /// Port number
    pub port: Option<u16>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_35f5eb891275eba8d69849ee_structured-v2_4389","chunk_sha256":"0c3faec7cf632e353f7164c7187dc62ddaf560df3c5f079ef3bb090b1d24d534","source_sha256":"9ada1f640b91072b96ffed1fd469cbef62fab4a4b53817088c603c2a7111f6ff","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_35f5eb891275eba8d69849ee"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"b86911f611dbcdb1aea4b0bafa0e7560ad192ad1414a6e9dd54bbdd51ba523b1","unstructured":"yes"} */ /// Fixed literal upstream IP:port; no URL credentials or request-time destination.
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
"group#a3403124162eaa2a483ebd901a5fafc99bc1b9d30b7a14ab08e973fa01dcf5ed":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a3403124162eaa2a483ebd901a5fafc99bc1b9d30b7a14ab08e973fa01dcf5ed","unstructured":"no","targets":["method_result:configure#/methods/configure/returns/$defs/ProxyConfig/properties/enabled","method_result:start_proxy#/methods/start_proxy/returns/$defs/ProxyConfig/properties/enabled","method_result:stop_proxy#/methods/stop_proxy/returns/$defs/ProxyConfig/properties/enabled","state#/fields/proxies/field_type/json_schema/$defs/ProxyConfig/properties/enabled"]},
"group#2c22b45f0447e91f6448147f2de85d23146a0fbe5134053a7c041ecb1ba2b66e":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_756866b158162bf4308d6a82_structured-v3_4","chunk_sha256":"c4448fce6954fe55dd23557a0bf173071b63017f890982846d25bd9b86af225d","source_sha256":"867fc4e8c0609089daccb9e2c2dc04e84e394cea1c1512dcb1b0ecdb3a7da75d","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/SECURITY.md","version_id":"ver_756866b158162bf4308d6a82"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"2c22b45f0447e91f6448147f2de85d23146a0fbe5134053a7c041ecb1ba2b66e","unstructured":"yes","targets":["method_result:configure#/methods/configure/returns/$defs/ProxyConfig/properties/bind_address","method_result:start_proxy#/methods/start_proxy/returns/$defs/ProxyConfig/properties/bind_address","method_result:stop_proxy#/methods/stop_proxy/returns/$defs/ProxyConfig/properties/bind_address","state#/fields/proxies/field_type/json_schema/$defs/ProxyConfig/properties/bind_address"]},
"group#fbcd5470962ed2a8c3fa90a3807c725190521a0a6c3a3688dbac284ff85c91ab":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_ffff43f05a7a24624fecd1f3_structured-v3_3","chunk_sha256":"266fd72fcd8f9e88a78bda6dbef7b6b0e93289ba01fe808d18d568676ff2db38","source_sha256":"ce95b3b3ea8de87c020ad4a91075241f6f863a77afe212ee828009830d6042d1","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_component_schema.json","version_id":"ver_ffff43f05a7a24624fecd1f3"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"fbcd5470962ed2a8c3fa90a3807c725190521a0a6c3a3688dbac284ff85c91ab","unstructured":"no","targets":["method_result:configure#/methods/configure/returns/$defs/ProxyConfig/properties/port","method_result:start_proxy#/methods/start_proxy/returns/$defs/ProxyConfig/properties/port","method_result:stop_proxy#/methods/stop_proxy/returns/$defs/ProxyConfig/properties/port","state#/fields/proxies/field_type/json_schema/$defs/ProxyConfig/properties/port"]},
"group#47efa5780ae0a39dc9c5f8ad7508a99ca3a599634679f6625269303a405b7f8c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[90,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"47efa5780ae0a39dc9c5f8ad7508a99ca3a599634679f6625269303a405b7f8c","unstructured":"yes","targets":["method_result:configure#/methods/configure/returns/$defs/ProxyConfig/properties/upstream","method_result:start_proxy#/methods/start_proxy/returns/$defs/ProxyConfig/properties/upstream","method_result:stop_proxy#/methods/stop_proxy/returns/$defs/ProxyConfig/properties/upstream","state#/fields/proxies/field_type/json_schema/$defs/ProxyConfig/properties/upstream"]},
"group#f4d704eca0b56245789a982cd1e2be7b86bc28cc216b185b9fec61045ddcfd88":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[10,990],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f4d704eca0b56245789a982cd1e2be7b86bc28cc216b185b9fec61045ddcfd88","unstructured":"yes","targets":["method_result:configure#/methods/configure/returns/$defs/ProxyStatus/properties/config","method_result:start_proxy#/methods/start_proxy/returns/$defs/ProxyStatus/properties/config","method_result:stop_proxy#/methods/stop_proxy/returns/$defs/ProxyStatus/properties/config","state#/fields/proxies/field_type/json_schema/$defs/ProxyStatus/properties/config"]},
"group#591bad2fb215a1b3efd98fd799dcb3194c20b4e6d2c45c3b5edce14b1d162a1d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"591bad2fb215a1b3efd98fd799dcb3194c20b4e6d2c45c3b5edce14b1d162a1d","unstructured":"no","targets":["method_result:configure#/methods/configure/returns/$defs/ProxyStatus/properties/running","method_result:start_proxy#/methods/start_proxy/returns/$defs/ProxyStatus/properties/running","method_result:stop_proxy#/methods/stop_proxy/returns/$defs/ProxyStatus/properties/running","state#/fields/proxies/field_type/json_schema/$defs/ProxyStatus/properties/running"]},
"group#f70eb3943103e12589440e2b48322964e8a4edeeaca69307b3e9b9642a91f24a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[100,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f70eb3943103e12589440e2b48322964e8a4edeeaca69307b3e9b9642a91f24a","unstructured":"yes","targets":["method_result:configure#/methods/configure/returns/$defs/ProxyStatus/properties/bound_address","method_result:start_proxy#/methods/start_proxy/returns/$defs/ProxyStatus/properties/bound_address","method_result:stop_proxy#/methods/stop_proxy/returns/$defs/ProxyStatus/properties/bound_address","state#/fields/proxies/field_type/json_schema/$defs/ProxyStatus/properties/bound_address"]},
"group#60efd6953e374a166941f11f8e79188bfc703c642b1d40a6c8f6f362bc0db536":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_501fd17bf51db5d87b4098e1_structured-v2_1534","chunk_sha256":"e7870088c6156e509a7a7deb037db712221670b44d1c80cf85c24f9e93209537","source_sha256":"315eab4d8dab69940b20f818f476416be8b990eb18233a0e761b3126a53da626","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_501fd17bf51db5d87b4098e1"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"60efd6953e374a166941f11f8e79188bfc703c642b1d40a6c8f6f362bc0db536","unstructured":"no","targets":["method_input:start_proxy#/methods/start_proxy/args/properties/port"]},
"group#2ade495f2973a0e572e27d4f76b0570ddec235bd67c552e20904c3ef1b6fd336":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_12dd515a3c8580167b322aff_structured-v3_2","chunk_sha256":"9ddde483c6303dceea812adf3e05579fff91d2430b50c6d4aead581d9ecc9d48","source_sha256":"7dd6adfa9f076fe3038a42160de1b0d8cee247823ca67ead2706acbff29dc490","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/cm/cm-7.md","version_id":"ver_12dd515a3c8580167b322aff"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"2ade495f2973a0e572e27d4f76b0570ddec235bd67c552e20904c3ef1b6fd336","unstructured":"no","targets":["method_input:configure#/methods/configure/args/properties/enabled"]},
"group#096b5f12383d53c5357af8a6f3bb27a957c641cccc40f57f9af492824808e506":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_a4bf287e6c75ef47a792e631_structured-v2_2866","chunk_sha256":"e7870088c6156e509a7a7deb037db712221670b44d1c80cf85c24f9e93209537","source_sha256":"9324021d5d88aeb4ba8f52dd225321bbc64ccc52af0270f9c1b26f1be18ed8ea","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_a4bf287e6c75ef47a792e631"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"096b5f12383d53c5357af8a6f3bb27a957c641cccc40f57f9af492824808e506","unstructured":"no","targets":["method_input:configure#/methods/configure/args/properties/port"]},
"group#b86911f611dbcdb1aea4b0bafa0e7560ad192ad1414a6e9dd54bbdd51ba523b1":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_35f5eb891275eba8d69849ee_structured-v2_4389","chunk_sha256":"0c3faec7cf632e353f7164c7187dc62ddaf560df3c5f079ef3bb090b1d24d534","source_sha256":"9ada1f640b91072b96ffed1fd469cbef62fab4a4b53817088c603c2a7111f6ff","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_35f5eb891275eba8d69849ee"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"b86911f611dbcdb1aea4b0bafa0e7560ad192ad1414a6e9dd54bbdd51ba523b1","unstructured":"yes","targets":["method_input:configure#/methods/configure/args/properties/upstream"]},
"group#8c1cb14e5370011a4508bf3b287ce3b1559a7647209f582462d92d2ca5a2a814":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"infrastructure","ip":[20,980],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8c1cb14e5370011a4508bf3b287ce3b1559a7647209f582462d92d2ca5a2a814","unstructured":"yes","targets":["state#/fields/proxies"]},
"group#7c34b00840e9af058e94471aa4e15c917b397de0aea4faefd702d43a5b8c6fb9":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"code_schema","ip":[60,940],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7c34b00840e9af058e94471aa4e15c917b397de0aea4faefd702d43a5b8c6fb9","unstructured":"unresolved","targets":["state#/fields/proxies/field_type/json_schema"]},
"group#8b5f74f973f5184663e8360b16a66ba68a1ef54ff3eeebff8fda044367498600":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"code_schema","ip":[20,980],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"8b5f74f973f5184663e8360b16a66ba68a1ef54ff3eeebff8fda044367498600","unstructured":"unresolved","targets":["method_result:configure#/methods/configure/returns/$defs/ProxyConfig","method_result:start_proxy#/methods/start_proxy/returns/$defs/ProxyConfig","method_result:stop_proxy#/methods/stop_proxy/returns/$defs/ProxyConfig","state#/fields/proxies/field_type/json_schema/$defs/ProxyConfig"]},
"group#59bab827ccb5ad751c0a3b43f4c4c83c301ba12e3be66671f0aded1875bd82a8":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"code_schema","ip":[20,980],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"59bab827ccb5ad751c0a3b43f4c4c83c301ba12e3be66671f0aded1875bd82a8","unstructured":"no","targets":["method_result:configure#/methods/configure/returns/$defs/ProxyConfig/additionalProperties","method_result:start_proxy#/methods/start_proxy/returns/$defs/ProxyConfig/additionalProperties","method_result:stop_proxy#/methods/stop_proxy/returns/$defs/ProxyConfig/additionalProperties","state#/fields/proxies/field_type/json_schema/$defs/ProxyConfig/additionalProperties"]},
"group#7038a38d31038311252438215b2a1e9375db6fa3d36568725a03441387ab0ca7":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"code_schema","ip":[20,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"7038a38d31038311252438215b2a1e9375db6fa3d36568725a03441387ab0ca7","unstructured":"unresolved","targets":["method_result:configure#/methods/configure/returns/$defs/ProxyStatus","method_result:start_proxy#/methods/start_proxy/returns/$defs/ProxyStatus","method_result:stop_proxy#/methods/stop_proxy/returns/$defs/ProxyStatus","state#/fields/proxies/field_type/json_schema/$defs/ProxyStatus"]},
"group#9a2f653268576f55625a19cfe0cdfdf4f1fe1a8b90cd05f149ecac0b9ca7b7fe":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"code_schema","ip":[20,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9a2f653268576f55625a19cfe0cdfdf4f1fe1a8b90cd05f149ecac0b9ca7b7fe","unstructured":"no","targets":["method_result:configure#/methods/configure/returns/$defs/ProxyStatus/additionalProperties","method_result:start_proxy#/methods/start_proxy/returns/$defs/ProxyStatus/additionalProperties","method_result:stop_proxy#/methods/stop_proxy/returns/$defs/ProxyStatus/additionalProperties","state#/fields/proxies/field_type/json_schema/$defs/ProxyStatus/additionalProperties"]},
"group#f8e22f0a5fd450d83f389a211b8b819d9bea9c194e3ba98f90db795a6a64ab66":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"infrastructure","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"f8e22f0a5fd450d83f389a211b8b819d9bea9c194e3ba98f90db795a6a64ab66","unstructured":"no","targets":["state#/fields/proxies/field_type/json_schema/additionalProperties"]},
"group#b9d661a14c6247028186ab1857544bdfa566b41834d29bf6023bb33842bcaa2e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"structural_metadata","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"b9d661a14c6247028186ab1857544bdfa566b41834d29bf6023bb33842bcaa2e","unstructured":"no","targets":["state#/fields/revision"]},
"group#e85989fa31576ae39899779f0f2190dff4487cdfaeeac8840b10aad7b8c88814":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"infrastructure","ip":[20,980],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e85989fa31576ae39899779f0f2190dff4487cdfaeeac8840b10aad7b8c88814","unstructured":"unresolved","targets":["method_input:configure#/methods/configure/args"]},
"group#497975b9012387b661e234a5f4d451e9f498557ea1ee3b10413fd6d5473f81fd":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"code_schema","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"497975b9012387b661e234a5f4d451e9f498557ea1ee3b10413fd6d5473f81fd","unstructured":"no","targets":["method_input:configure#/methods/configure/args/additionalProperties"]},
"group#72aa10dca11a5a77311169bb47ddc4e5afa229952e1da544e074250eb3b063e7":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"infrastructure","ip":[10,990],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"72aa10dca11a5a77311169bb47ddc4e5afa229952e1da544e074250eb3b063e7","unstructured":"yes","targets":["method_input:configure#/methods/configure/args/properties/bind_address"]},
"group#5eed4026f3c9656a0f83499591f40902b09206b7174f92e70df01e4fdd77290d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"infrastructure","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5eed4026f3c9656a0f83499591f40902b09206b7174f92e70df01e4fdd77290d","unstructured":"no","targets":["method_input:configure#/methods/configure/args/properties/expected_revision"]},
"group#bad0d860a4d9c2e739637b1930a3b08a54e0fc96eb9bc28878831d7ed9d4b6df":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"infrastructure","ip":[20,990],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"bad0d860a4d9c2e739637b1930a3b08a54e0fc96eb9bc28878831d7ed9d4b6df","unstructured":"yes","targets":["method_input:configure#/methods/configure/args/properties/name"]},
"group#7e215683d060f93f8d28a51f7037a5b4bc14dbf486e534c9ee456254eb7c6cdb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"infrastructure","ip":[20,980],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7e215683d060f93f8d28a51f7037a5b4bc14dbf486e534c9ee456254eb7c6cdb","unstructured":"unresolved","targets":["method_result:configure#/methods/configure/returns"]},
"group#127cd067cf5a19c901069cba13529199badc756a09714a32024ad6ca3f3db73d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"code_schema","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"127cd067cf5a19c901069cba13529199badc756a09714a32024ad6ca3f3db73d","unstructured":"no","targets":["method_result:configure#/methods/configure/returns/additionalProperties"]},
"group#d77241a6f474069f018db9d138ffb3aa577abd7dd50481657f4063646a516e92":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"infrastructure","ip":[30,970],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"d77241a6f474069f018db9d138ffb3aa577abd7dd50481657f4063646a516e92","unstructured":"yes","targets":["method_result:configure#/methods/configure/returns/properties/name"]},
"group#c9f89378719b8a3698517fcc788f46ca2d06a2877cb294d7accc4b5fb2f91716":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"structural_metadata","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c9f89378719b8a3698517fcc788f46ca2d06a2877cb294d7accc4b5fb2f91716","unstructured":"no","targets":["method_result:configure#/methods/configure/returns/properties/revision"]},
"group#5290292e940722e94b27a51cd1fa56a66e05c8733ee4827d1eaf96920c3ef921":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"5290292e940722e94b27a51cd1fa56a66e05c8733ee4827d1eaf96920c3ef921","unstructured":"no","targets":["method_result:configure#/methods/configure/returns/properties/status"]},
"group#96c039ad70af2a31eb13ec66d205b7578221dbc0716788c8ef6462ebc7dd9508":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"infrastructure","ip":[20,980],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"96c039ad70af2a31eb13ec66d205b7578221dbc0716788c8ef6462ebc7dd9508","unstructured":"unresolved","targets":["method_input:start_proxy#/methods/start_proxy/args"]},
"group#9c3149c9bacfde46d3b5125eb5dab086f45e5bfb19a45aac13991de1b9aac079":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"code_schema","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9c3149c9bacfde46d3b5125eb5dab086f45e5bfb19a45aac13991de1b9aac079","unstructured":"no","targets":["method_input:start_proxy#/methods/start_proxy/args/additionalProperties"]},
"group#8bf7ca6c177beca2dad1e874d181272ceeba495b013ed013453493289cf1b689":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8bf7ca6c177beca2dad1e874d181272ceeba495b013ed013453493289cf1b689","unstructured":"no","targets":["method_input:start_proxy#/methods/start_proxy/args/properties/expected_revision"]},
"group#5de3bcd1962d9d625692fe64a8903aaf66dc6559e19645878a2f42388b8901b5":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[20,980],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"5de3bcd1962d9d625692fe64a8903aaf66dc6559e19645878a2f42388b8901b5","unstructured":"yes","targets":["method_input:start_proxy#/methods/start_proxy/args/properties/name"]},
"group#148d29cc6212cb3306745c3bd1d4ee0a0b500052d03372f8ccd6b5ca725597fd":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"code_schema","ip":[20,980],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"148d29cc6212cb3306745c3bd1d4ee0a0b500052d03372f8ccd6b5ca725597fd","unstructured":"no","targets":["method_result:start_proxy#/methods/start_proxy/returns"]},
"group#9299045421172981c8c31f1a0dfc9becc1135a67e262866c0b7dd98a11452c6e":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_2cce6fbde62d2997efd282ad_structured-v3_28","chunk_sha256":"786a3e282618266a4a6e7bedfd1e2b9a4399d46e020d6c5a8e1f07367c1247ff","source_sha256":"4f9e277a177adbcca9527612ce450a33dc6096773fa229d413d801d196c61985","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_assessment-results_schema.json","version_id":"ver_2cce6fbde62d2997efd282ad"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"9299045421172981c8c31f1a0dfc9becc1135a67e262866c0b7dd98a11452c6e","unstructured":"no","targets":["method_result:start_proxy#/methods/start_proxy/returns/additionalProperties"]},
"group#7a8e88f9063322cfb60565d032c94498c46cd7a1b239201dc80da621a44a0618":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"infrastructure","ip":[30,970],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"7a8e88f9063322cfb60565d032c94498c46cd7a1b239201dc80da621a44a0618","unstructured":"yes","targets":["method_result:start_proxy#/methods/start_proxy/returns/properties/name"]},
"group#74d8ecddce8eb01ba70304143085b32bf077670241cef3fd09343a4bf62adfab":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"74d8ecddce8eb01ba70304143085b32bf077670241cef3fd09343a4bf62adfab","unstructured":"no","targets":["method_result:start_proxy#/methods/start_proxy/returns/properties/revision"]},
"group#ae3280927283e637b5a46173765433f5be62633a93f93a72c33d4f9686fdb3e2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"ae3280927283e637b5a46173765433f5be62633a93f93a72c33d4f9686fdb3e2","unstructured":"no","targets":["method_result:start_proxy#/methods/start_proxy/returns/properties/status"]},
"group#399c0495897604f31713eb1f55e5cffb38153a08a3a2320f4551d7d645ce41f1":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"code_schema","ip":[20,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"399c0495897604f31713eb1f55e5cffb38153a08a3a2320f4551d7d645ce41f1","unstructured":"unresolved","targets":["method_input:stop_proxy#/methods/stop_proxy/args"]},
"group#f0fb0b15d71c3766def01bdbdb1e99b4b8aa8a574c164f7c7f215365634f6269":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"code_schema","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f0fb0b15d71c3766def01bdbdb1e99b4b8aa8a574c164f7c7f215365634f6269","unstructured":"no","targets":["method_input:stop_proxy#/methods/stop_proxy/args/additionalProperties"]},
"group#dc1297793623e53b3868bc037fad28d61081a0b421c717f22500a71452feca59":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dc1297793623e53b3868bc037fad28d61081a0b421c717f22500a71452feca59","unstructured":"no","targets":["method_input:stop_proxy#/methods/stop_proxy/args/properties/expected_revision"]},
"group#c888ea3def057f3eaef6b2cb35c0c3cc99fc98b61fe637ccfaf6165b4b898e39":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[30,980],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c888ea3def057f3eaef6b2cb35c0c3cc99fc98b61fe637ccfaf6165b4b898e39","unstructured":"yes","targets":["method_input:stop_proxy#/methods/stop_proxy/args/properties/name"]},
"group#68c54bfbc68d9749896326626bcbf6135533cad6dd24798e73dee20f3d2bed43":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"code_schema","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"68c54bfbc68d9749896326626bcbf6135533cad6dd24798e73dee20f3d2bed43","unstructured":"yes","targets":["method_result:stop_proxy#/methods/stop_proxy/returns"]},
"group#74f96b54fddb715837a89cecafca97d43330569f76ea8c4364bf55e7a1878404":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"code_schema","ip":[40,960],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"74f96b54fddb715837a89cecafca97d43330569f76ea8c4364bf55e7a1878404","unstructured":"no","targets":["method_result:stop_proxy#/methods/stop_proxy/returns/additionalProperties"]},
"group#4ce856d15a33b7d417e88fbab77ae96ad37c1b006afced6b72bef00b871559cc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[20,980],"pii":[150,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4ce856d15a33b7d417e88fbab77ae96ad37c1b006afced6b72bef00b871559cc","unstructured":"yes","targets":["method_result:stop_proxy#/methods/stop_proxy/returns/properties/name"]},
"group#be4b109a0ec32c65aa480434b71df3e2925eb7493078a37b26a37e8338f094e0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"be4b109a0ec32c65aa480434b71df3e2925eb7493078a37b26a37e8338f094e0","unstructured":"no","targets":["method_result:stop_proxy#/methods/stop_proxy/returns/properties/revision"]},
"group#164c18a3f4acd3f9a43b55e7055e36fb35294f3efd2e93f5ed760e6fd3cfa155":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"164c18a3f4acd3f9a43b55e7055e36fb35294f3efd2e93f5ed760e6fd3cfa155","unstructured":"unresolved","targets":["method_result:stop_proxy#/methods/stop_proxy/returns/properties/status"]}
}"####,
    }
}
// End source-owned Jev field context.
