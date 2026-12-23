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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"1f9a693c268f4b14a74f18d771704faf4ab73ea2eba50b963708505f22cc8b49","unstructured":"no"} */ pub enabled: bool,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_756866b158162bf4308d6a82_structured-v3_4","chunk_sha256":"c4448fce6954fe55dd23557a0bf173071b63017f890982846d25bd9b86af225d","source_sha256":"867fc4e8c0609089daccb9e2c2dc04e84e394cea1c1512dcb1b0ecdb3a7da75d","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/SECURITY.md","version_id":"ver_756866b158162bf4308d6a82"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"2c22b45f0447e91f6448147f2de85d23146a0fbe5134053a7c041ecb1ba2b66e","unstructured":"yes"} */ /// Literal local IP address; host names are not accepted for binding.
    pub bind_address: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_ffff43f05a7a24624fecd1f3_structured-v3_3","chunk_sha256":"266fd72fcd8f9e88a78bda6dbef7b6b0e93289ba01fe808d18d568676ff2db38","source_sha256":"ce95b3b3ea8de87c020ad4a91075241f6f863a77afe212ee828009830d6042d1","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_component_schema.json","version_id":"ver_ffff43f05a7a24624fecd1f3"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"fbcd5470962ed2a8c3fa90a3807c725190521a0a6c3a3688dbac284ff85c91ab","unstructured":"no"} */ #[schemars(range(min = 1, max = 65535))]
    pub port: u16,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"5517575cda6dcf3be37b5fc63d865a057f61f39c4c01a8623fabb9a23d74f692","unstructured":"yes"} */ /// Fixed literal IP:port destination (IPv6 uses brackets).
    pub upstream: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProxyStatus {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"0cab3c7d8f1bc4df138294d6291985758b0f4b5d0f7e4656306af5c535618566","unstructured":"yes"} */ pub config: ProxyConfig,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"aa1c13c7d0afa8f7d61afafa1d4b5dacb67a256d3e75c71292c6153cb91a6108","unstructured":"no"} */ pub running: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"26ebf6a89fd996afbe20c42712aa081f31d11e206af211220640ea5207442bcf","unstructured":"yes"} */ pub bound_address: Option<String>,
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
"group#1f9a693c268f4b14a74f18d771704faf4ab73ea2eba50b963708505f22cc8b49":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"1f9a693c268f4b14a74f18d771704faf4ab73ea2eba50b963708505f22cc8b49","unstructured":"no","targets":["method_result:configure#/methods/configure/returns/$defs/ProxyConfig/properties/enabled","method_result:start_proxy#/methods/start_proxy/returns/$defs/ProxyConfig/properties/enabled","method_result:stop_proxy#/methods/stop_proxy/returns/$defs/ProxyConfig/properties/enabled","state#/fields/proxies/field_type/json_schema/$defs/ProxyConfig/properties/enabled"]},
"group#2c22b45f0447e91f6448147f2de85d23146a0fbe5134053a7c041ecb1ba2b66e":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_756866b158162bf4308d6a82_structured-v3_4","chunk_sha256":"c4448fce6954fe55dd23557a0bf173071b63017f890982846d25bd9b86af225d","source_sha256":"867fc4e8c0609089daccb9e2c2dc04e84e394cea1c1512dcb1b0ecdb3a7da75d","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/SECURITY.md","version_id":"ver_756866b158162bf4308d6a82"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"2c22b45f0447e91f6448147f2de85d23146a0fbe5134053a7c041ecb1ba2b66e","unstructured":"yes","targets":["method_result:configure#/methods/configure/returns/$defs/ProxyConfig/properties/bind_address","method_result:start_proxy#/methods/start_proxy/returns/$defs/ProxyConfig/properties/bind_address","method_result:stop_proxy#/methods/stop_proxy/returns/$defs/ProxyConfig/properties/bind_address","state#/fields/proxies/field_type/json_schema/$defs/ProxyConfig/properties/bind_address"]},
"group#fbcd5470962ed2a8c3fa90a3807c725190521a0a6c3a3688dbac284ff85c91ab":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_ffff43f05a7a24624fecd1f3_structured-v3_3","chunk_sha256":"266fd72fcd8f9e88a78bda6dbef7b6b0e93289ba01fe808d18d568676ff2db38","source_sha256":"ce95b3b3ea8de87c020ad4a91075241f6f863a77afe212ee828009830d6042d1","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_component_schema.json","version_id":"ver_ffff43f05a7a24624fecd1f3"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"fbcd5470962ed2a8c3fa90a3807c725190521a0a6c3a3688dbac284ff85c91ab","unstructured":"no","targets":["method_result:configure#/methods/configure/returns/$defs/ProxyConfig/properties/port","method_result:start_proxy#/methods/start_proxy/returns/$defs/ProxyConfig/properties/port","method_result:stop_proxy#/methods/stop_proxy/returns/$defs/ProxyConfig/properties/port","state#/fields/proxies/field_type/json_schema/$defs/ProxyConfig/properties/port"]},
"group#5517575cda6dcf3be37b5fc63d865a057f61f39c4c01a8623fabb9a23d74f692":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"5517575cda6dcf3be37b5fc63d865a057f61f39c4c01a8623fabb9a23d74f692","unstructured":"yes","targets":["method_result:configure#/methods/configure/returns/$defs/ProxyConfig/properties/upstream","method_result:start_proxy#/methods/start_proxy/returns/$defs/ProxyConfig/properties/upstream","method_result:stop_proxy#/methods/stop_proxy/returns/$defs/ProxyConfig/properties/upstream","state#/fields/proxies/field_type/json_schema/$defs/ProxyConfig/properties/upstream"]},
"group#0cab3c7d8f1bc4df138294d6291985758b0f4b5d0f7e4656306af5c535618566":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"0cab3c7d8f1bc4df138294d6291985758b0f4b5d0f7e4656306af5c535618566","unstructured":"yes","targets":["method_result:configure#/methods/configure/returns/$defs/ProxyStatus/properties/config","method_result:start_proxy#/methods/start_proxy/returns/$defs/ProxyStatus/properties/config","method_result:stop_proxy#/methods/stop_proxy/returns/$defs/ProxyStatus/properties/config","state#/fields/proxies/field_type/json_schema/$defs/ProxyStatus/properties/config"]},
"group#aa1c13c7d0afa8f7d61afafa1d4b5dacb67a256d3e75c71292c6153cb91a6108":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"aa1c13c7d0afa8f7d61afafa1d4b5dacb67a256d3e75c71292c6153cb91a6108","unstructured":"no","targets":["method_result:configure#/methods/configure/returns/$defs/ProxyStatus/properties/running","method_result:start_proxy#/methods/start_proxy/returns/$defs/ProxyStatus/properties/running","method_result:stop_proxy#/methods/stop_proxy/returns/$defs/ProxyStatus/properties/running","state#/fields/proxies/field_type/json_schema/$defs/ProxyStatus/properties/running"]},
"group#26ebf6a89fd996afbe20c42712aa081f31d11e206af211220640ea5207442bcf":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"26ebf6a89fd996afbe20c42712aa081f31d11e206af211220640ea5207442bcf","unstructured":"yes","targets":["method_result:configure#/methods/configure/returns/$defs/ProxyStatus/properties/bound_address","method_result:start_proxy#/methods/start_proxy/returns/$defs/ProxyStatus/properties/bound_address","method_result:stop_proxy#/methods/stop_proxy/returns/$defs/ProxyStatus/properties/bound_address","state#/fields/proxies/field_type/json_schema/$defs/ProxyStatus/properties/bound_address"]},
"group#60efd6953e374a166941f11f8e79188bfc703c642b1d40a6c8f6f362bc0db536":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_501fd17bf51db5d87b4098e1_structured-v2_1534","chunk_sha256":"e7870088c6156e509a7a7deb037db712221670b44d1c80cf85c24f9e93209537","source_sha256":"315eab4d8dab69940b20f818f476416be8b990eb18233a0e761b3126a53da626","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_501fd17bf51db5d87b4098e1"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"60efd6953e374a166941f11f8e79188bfc703c642b1d40a6c8f6f362bc0db536","unstructured":"no","targets":["method_input:start_proxy#/methods/start_proxy/args/properties/port"]},
"group#2ade495f2973a0e572e27d4f76b0570ddec235bd67c552e20904c3ef1b6fd336":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_12dd515a3c8580167b322aff_structured-v3_2","chunk_sha256":"9ddde483c6303dceea812adf3e05579fff91d2430b50c6d4aead581d9ecc9d48","source_sha256":"7dd6adfa9f076fe3038a42160de1b0d8cee247823ca67ead2706acbff29dc490","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/cm/cm-7.md","version_id":"ver_12dd515a3c8580167b322aff"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"2ade495f2973a0e572e27d4f76b0570ddec235bd67c552e20904c3ef1b6fd336","unstructured":"no","targets":["method_input:configure#/methods/configure/args/properties/enabled"]},
"group#096b5f12383d53c5357af8a6f3bb27a957c641cccc40f57f9af492824808e506":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_a4bf287e6c75ef47a792e631_structured-v2_2866","chunk_sha256":"e7870088c6156e509a7a7deb037db712221670b44d1c80cf85c24f9e93209537","source_sha256":"9324021d5d88aeb4ba8f52dd225321bbc64ccc52af0270f9c1b26f1be18ed8ea","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_a4bf287e6c75ef47a792e631"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"096b5f12383d53c5357af8a6f3bb27a957c641cccc40f57f9af492824808e506","unstructured":"no","targets":["method_input:configure#/methods/configure/args/properties/port"]},
"group#b86911f611dbcdb1aea4b0bafa0e7560ad192ad1414a6e9dd54bbdd51ba523b1":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_35f5eb891275eba8d69849ee_structured-v2_4389","chunk_sha256":"0c3faec7cf632e353f7164c7187dc62ddaf560df3c5f079ef3bb090b1d24d534","source_sha256":"9ada1f640b91072b96ffed1fd469cbef62fab4a4b53817088c603c2a7111f6ff","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_35f5eb891275eba8d69849ee"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"b86911f611dbcdb1aea4b0bafa0e7560ad192ad1414a6e9dd54bbdd51ba523b1","unstructured":"yes","targets":["method_input:configure#/methods/configure/args/properties/upstream"]},
"group#60029fcf3edf5462b6267a444880f28d50a5a94d0d0f76e8fb1c54ad6308a743":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"60029fcf3edf5462b6267a444880f28d50a5a94d0d0f76e8fb1c54ad6308a743","unstructured":"yes","targets":["state#/fields/proxies"]},
"group#77b46b08173f8c9d48fc9fec8bbd111b512321cce71f09e627e69da5dc292460":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"77b46b08173f8c9d48fc9fec8bbd111b512321cce71f09e627e69da5dc292460","unstructured":"unresolved","targets":["state#/fields/proxies/field_type/json_schema"]},
"group#58b96645f2039483916df8a728f21289906f1c8d0efb5baa78071378f8a6fd7b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"58b96645f2039483916df8a728f21289906f1c8d0efb5baa78071378f8a6fd7b","unstructured":"unresolved","targets":["method_result:configure#/methods/configure/returns/$defs/ProxyConfig","method_result:start_proxy#/methods/start_proxy/returns/$defs/ProxyConfig","method_result:stop_proxy#/methods/stop_proxy/returns/$defs/ProxyConfig","state#/fields/proxies/field_type/json_schema/$defs/ProxyConfig"]},
"group#47e5ae9e17f3d74a370f0ad49fdb6fc648d96ab06334795cdf4fd08c1c5894df":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"47e5ae9e17f3d74a370f0ad49fdb6fc648d96ab06334795cdf4fd08c1c5894df","unstructured":"no","targets":["method_result:configure#/methods/configure/returns/$defs/ProxyConfig/additionalProperties","method_result:start_proxy#/methods/start_proxy/returns/$defs/ProxyConfig/additionalProperties","method_result:stop_proxy#/methods/stop_proxy/returns/$defs/ProxyConfig/additionalProperties","state#/fields/proxies/field_type/json_schema/$defs/ProxyConfig/additionalProperties"]},
"group#32262a5e97d4df16e9842b91fe7b9c92eacbe70ef0ed70c21c009a3401329f17":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"32262a5e97d4df16e9842b91fe7b9c92eacbe70ef0ed70c21c009a3401329f17","unstructured":"unresolved","targets":["method_result:configure#/methods/configure/returns/$defs/ProxyStatus","method_result:start_proxy#/methods/start_proxy/returns/$defs/ProxyStatus","method_result:stop_proxy#/methods/stop_proxy/returns/$defs/ProxyStatus","state#/fields/proxies/field_type/json_schema/$defs/ProxyStatus"]},
"group#240e11e8fd4d0a19511d6447272f4704309b0069366ae40343679ce90a9ad1b5":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"240e11e8fd4d0a19511d6447272f4704309b0069366ae40343679ce90a9ad1b5","unstructured":"no","targets":["method_result:configure#/methods/configure/returns/$defs/ProxyStatus/additionalProperties","method_result:start_proxy#/methods/start_proxy/returns/$defs/ProxyStatus/additionalProperties","method_result:stop_proxy#/methods/stop_proxy/returns/$defs/ProxyStatus/additionalProperties","state#/fields/proxies/field_type/json_schema/$defs/ProxyStatus/additionalProperties"]},
"group#08be72ec719971fca26ce0989dea89a39641287cab6a59905356810ee7ec3a3f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"08be72ec719971fca26ce0989dea89a39641287cab6a59905356810ee7ec3a3f","unstructured":"no","targets":["state#/fields/proxies/field_type/json_schema/additionalProperties"]},
"group#e0577210141910902c0a6e082fa1b4e5a501693013a7a955f219fefcfc5c9308":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"e0577210141910902c0a6e082fa1b4e5a501693013a7a955f219fefcfc5c9308","unstructured":"no","targets":["state#/fields/revision"]},
"group#9b93ac571dc8a2f6323914ac483fbf89b4b8a22cbff0769da93e1631e51cedcd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9b93ac571dc8a2f6323914ac483fbf89b4b8a22cbff0769da93e1631e51cedcd","unstructured":"unresolved","targets":["method_input:configure#/methods/configure/args"]},
"group#92b605e473810bd625237654430ddb8c772dff97ece981954f3806692c517080":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"92b605e473810bd625237654430ddb8c772dff97ece981954f3806692c517080","unstructured":"no","targets":["method_input:configure#/methods/configure/args/additionalProperties"]},
"group#8cf6203b64880be789956811b5e9e08a87aedc3e05d24cedf660a9cea2043963":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"8cf6203b64880be789956811b5e9e08a87aedc3e05d24cedf660a9cea2043963","unstructured":"yes","targets":["method_input:configure#/methods/configure/args/properties/bind_address"]},
"group#d1fb1391f4f8e54a180273f4920518a484c4f8d1120dfe7d7d35655270616b83":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d1fb1391f4f8e54a180273f4920518a484c4f8d1120dfe7d7d35655270616b83","unstructured":"no","targets":["method_input:configure#/methods/configure/args/properties/expected_revision"]},
"group#827dea408c6f7c6e2c71f0d166968dd90d902698bb5405b548253d90eba3e1d8":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"827dea408c6f7c6e2c71f0d166968dd90d902698bb5405b548253d90eba3e1d8","unstructured":"yes","targets":["method_input:configure#/methods/configure/args/properties/name"]},
"group#8a899ee5a5fa60b103f1a297aeb38e0ad83546d06439b4b18d00d70be61e4b1a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8a899ee5a5fa60b103f1a297aeb38e0ad83546d06439b4b18d00d70be61e4b1a","unstructured":"unresolved","targets":["method_result:configure#/methods/configure/returns"]},
"group#7909edeee4ae9b04c600dd5691f28c0751a88758a3678a672c1eeb3ee4a17188":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7909edeee4ae9b04c600dd5691f28c0751a88758a3678a672c1eeb3ee4a17188","unstructured":"no","targets":["method_result:configure#/methods/configure/returns/additionalProperties"]},
"group#088e1073f8d815a27d5584d082a576fe42babda9799811cdd50278de6c3770a7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"088e1073f8d815a27d5584d082a576fe42babda9799811cdd50278de6c3770a7","unstructured":"yes","targets":["method_result:configure#/methods/configure/returns/properties/name"]},
"group#430a2df4ec58db9c52d3cbc30386ea5b344b37358460a58fce860cc52318b706":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"430a2df4ec58db9c52d3cbc30386ea5b344b37358460a58fce860cc52318b706","unstructured":"no","targets":["method_result:configure#/methods/configure/returns/properties/revision"]},
"group#a0958f55b7800cabe372f12d020471104a0411ba8338498c90facb41c4a010af":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"a0958f55b7800cabe372f12d020471104a0411ba8338498c90facb41c4a010af","unstructured":"no","targets":["method_result:configure#/methods/configure/returns/properties/status"]},
"group#ca2747c766d3be4b8152818d2fd0ce2dd3e27567233df1e0fe9470b930d4b8af":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ca2747c766d3be4b8152818d2fd0ce2dd3e27567233df1e0fe9470b930d4b8af","unstructured":"unresolved","targets":["method_input:start_proxy#/methods/start_proxy/args"]},
"group#8e5eda44f529a803114b5d619394f9c4f345e0e10433718ebe7d61a9b37b0c99":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8e5eda44f529a803114b5d619394f9c4f345e0e10433718ebe7d61a9b37b0c99","unstructured":"no","targets":["method_input:start_proxy#/methods/start_proxy/args/additionalProperties"]},
"group#9ee9709b15442af2100845c8d7110e6f4d334573bce2f801ea919a9ab46347c1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9ee9709b15442af2100845c8d7110e6f4d334573bce2f801ea919a9ab46347c1","unstructured":"no","targets":["method_input:start_proxy#/methods/start_proxy/args/properties/expected_revision"]},
"group#009dc9f4e4f4d1ca7d5a94ec9cb9bb763518e745ac38c2e857345804cd604300":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"009dc9f4e4f4d1ca7d5a94ec9cb9bb763518e745ac38c2e857345804cd604300","unstructured":"yes","targets":["method_input:start_proxy#/methods/start_proxy/args/properties/name"]},
"group#47fed8886d527910757cd8049e39a2a295a42da99284b77e678f03cbe98725ff":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"47fed8886d527910757cd8049e39a2a295a42da99284b77e678f03cbe98725ff","unstructured":"no","targets":["method_result:start_proxy#/methods/start_proxy/returns"]},
"group#9299045421172981c8c31f1a0dfc9becc1135a67e262866c0b7dd98a11452c6e":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_2cce6fbde62d2997efd282ad_structured-v3_28","chunk_sha256":"786a3e282618266a4a6e7bedfd1e2b9a4399d46e020d6c5a8e1f07367c1247ff","source_sha256":"4f9e277a177adbcca9527612ce450a33dc6096773fa229d413d801d196c61985","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_assessment-results_schema.json","version_id":"ver_2cce6fbde62d2997efd282ad"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"9299045421172981c8c31f1a0dfc9becc1135a67e262866c0b7dd98a11452c6e","unstructured":"no","targets":["method_result:start_proxy#/methods/start_proxy/returns/additionalProperties"]},
"group#13fa5f25f7e9b3418a0a18e06855b843b8b70b8ccab50c00324c5d67f50fd5ba":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"13fa5f25f7e9b3418a0a18e06855b843b8b70b8ccab50c00324c5d67f50fd5ba","unstructured":"yes","targets":["method_result:start_proxy#/methods/start_proxy/returns/properties/name"]},
"group#c46c2f037caafffdef3c4cb3d56f13e9b54c6964c205ff230e3f01d6a04a4d2f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c46c2f037caafffdef3c4cb3d56f13e9b54c6964c205ff230e3f01d6a04a4d2f","unstructured":"no","targets":["method_result:start_proxy#/methods/start_proxy/returns/properties/revision"]},
"group#6890064c5ad0388d7161590fd38cd367b73db3089f7e5076778c0d9fb8bb0cb7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"6890064c5ad0388d7161590fd38cd367b73db3089f7e5076778c0d9fb8bb0cb7","unstructured":"no","targets":["method_result:start_proxy#/methods/start_proxy/returns/properties/status"]},
"group#b70c98a933c861953d8902ec4327db70bc35ddde52d47b32fb9cc674911baf88":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b70c98a933c861953d8902ec4327db70bc35ddde52d47b32fb9cc674911baf88","unstructured":"unresolved","targets":["method_input:stop_proxy#/methods/stop_proxy/args"]},
"group#263135d480a3d474ee973b46aa8c7837472bb4b57b6e67b564836c6859660efc":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"263135d480a3d474ee973b46aa8c7837472bb4b57b6e67b564836c6859660efc","unstructured":"no","targets":["method_input:stop_proxy#/methods/stop_proxy/args/additionalProperties"]},
"group#d1e17e4b7e3e6c1e28f800ca0daf834cd7d23b93e2ea4eaf10ceb13910355d67":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d1e17e4b7e3e6c1e28f800ca0daf834cd7d23b93e2ea4eaf10ceb13910355d67","unstructured":"no","targets":["method_input:stop_proxy#/methods/stop_proxy/args/properties/expected_revision"]},
"group#08f887c3b9dc370d69b884b4887b5ab8ff0c4d2ac328377d8cc0774e33966edc":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"08f887c3b9dc370d69b884b4887b5ab8ff0c4d2ac328377d8cc0774e33966edc","unstructured":"yes","targets":["method_input:stop_proxy#/methods/stop_proxy/args/properties/name"]},
"group#74b2afaa37cbdeb7b3d870bd88a2b1703d66f9a999275b2d8218a6876308cf43":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"74b2afaa37cbdeb7b3d870bd88a2b1703d66f9a999275b2d8218a6876308cf43","unstructured":"yes","targets":["method_result:stop_proxy#/methods/stop_proxy/returns"]},
"group#9f86263a05bcf24c48dd7d8b76a3c8fda2b802db8018352e829d59468daa2c2d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9f86263a05bcf24c48dd7d8b76a3c8fda2b802db8018352e829d59468daa2c2d","unstructured":"no","targets":["method_result:stop_proxy#/methods/stop_proxy/returns/additionalProperties"]},
"group#7b1bd1058b199a2c327f1b22e6a3256ef41363a46f076aae3d24295eb98b379b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7b1bd1058b199a2c327f1b22e6a3256ef41363a46f076aae3d24295eb98b379b","unstructured":"yes","targets":["method_result:stop_proxy#/methods/stop_proxy/returns/properties/name"]},
"group#2a24c43532f95aabb5b92023311b5f941817116ca29e185e04149789fbe59218":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2a24c43532f95aabb5b92023311b5f941817116ca29e185e04149789fbe59218","unstructured":"no","targets":["method_result:stop_proxy#/methods/stop_proxy/returns/properties/revision"]},
"group#6c0bb479b27685f45525c1fdb2b6afc37e869a21a8201255e0f4b8a3ff40da12":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"6c0bb479b27685f45525c1fdb2b6afc37e869a21a8201255e0f4b8a3ff40da12","unstructured":"unresolved","targets":["method_result:stop_proxy#/methods/stop_proxy/returns/properties/status"]}
}"####,
    }
}
// End source-owned Jev field context.
