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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"1eff1c97b1614d2f39defa9d54587058a4366c07a4067215317bb1f58742a1fb","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ pub enabled: bool,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_756866b158162bf4308d6a82_structured-v3_4","chunk_sha256":"c4448fce6954fe55dd23557a0bf173071b63017f890982846d25bd9b86af225d","source_sha256":"867fc4e8c0609089daccb9e2c2dc04e84e394cea1c1512dcb1b0ecdb3a7da75d","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/SECURITY.md","version_id":"ver_756866b158162bf4308d6a82"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"c55ae2dec38e4fda8d259789aab2444d8a6f145f5ff63fd9a41b4f9f783dfd11","st":[31,1000,3],"unstructured":"yes","semantic_type_hint":"ip_address"} */ /// Literal local IP address; host names are not accepted for binding.
    pub bind_address: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_ffff43f05a7a24624fecd1f3_structured-v3_3","chunk_sha256":"266fd72fcd8f9e88a78bda6dbef7b6b0e93289ba01fe808d18d568676ff2db38","source_sha256":"ce95b3b3ea8de87c020ad4a91075241f6f863a77afe212ee828009830d6042d1","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_component_schema.json","version_id":"ver_ffff43f05a7a24624fecd1f3"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"0a254c09bec3fc670ea3b257596c435de08ec389bab8585d41e7f9ccbc8ac539","st":[50,1000,3],"unstructured":"no","semantic_type_hint":"port_number"} */ #[schemars(range(min = 1, max = 65535))]
    pub port: u16,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[90,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"d9382595830d17b232e7270947bb7979a259beb134d43bed842bf35c5dcfa765","st":[31,720,3],"unstructured":"yes","semantic_type_hint":"ip_address"} */ /// Fixed literal IP:port destination (IPv6 uses brackets).
    pub upstream: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProxyStatus {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[10,990],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"5ecea0a4321504000b80077c372f9e7225296796d118075ffad749002d6d6850","st":[59,590,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub config: ProxyConfig,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"6d7702b624dedba17bb997098a7dfb898932e49f511684067a8c2fe7de09b2f8","st":[1,910,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ pub running: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[100,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9129b991bf11c1fd9b451cbfd0536aa01b068fb3f5534fd7108119c9d7f5c688","st":[31,640,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub bound_address: Option<String>,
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
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_501fd17bf51db5d87b4098e1_structured-v2_1534","chunk_sha256":"e7870088c6156e509a7a7deb037db712221670b44d1c80cf85c24f9e93209537","source_sha256":"315eab4d8dab69940b20f818f476416be8b990eb18233a0e761b3126a53da626","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_501fd17bf51db5d87b4098e1"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"4972b7f32775a30cf6c437e2f01db1b88f53e249c9f15fcbbe7c6cd1ce04ab62","st":[50,1000,3],"unstructured":"no","semantic_type_hint":"port_number"} */ /// Port to bind to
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
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_12dd515a3c8580167b322aff_structured-v3_2","chunk_sha256":"9ddde483c6303dceea812adf3e05579fff91d2430b50c6d4aead581d9ecc9d48","source_sha256":"7dd6adfa9f076fe3038a42160de1b0d8cee247823ca67ead2706acbff29dc490","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/cm/cm-7.md","version_id":"ver_12dd515a3c8580167b322aff"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"164c8aeba237b8f9ea3b0da8b399105bdf5649de9295eaf9e22553d42789984d","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// Enable/disable the proxy
    pub enabled: Option<bool>,
    pub bind_address: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_a4bf287e6c75ef47a792e631_structured-v2_2866","chunk_sha256":"e7870088c6156e509a7a7deb037db712221670b44d1c80cf85c24f9e93209537","source_sha256":"9324021d5d88aeb4ba8f52dd225321bbc64ccc52af0270f9c1b26f1be18ed8ea","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_a4bf287e6c75ef47a792e631"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"472bc8441d04962af7187d3d47827db74281859a89e8ad72ce8d07e4f25e9fa5","st":[50,1000,3],"unstructured":"no","semantic_type_hint":"port_number"} */ /// Port number
    pub port: Option<u16>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_35f5eb891275eba8d69849ee_structured-v2_4389","chunk_sha256":"0c3faec7cf632e353f7164c7187dc62ddaf560df3c5f079ef3bb090b1d24d534","source_sha256":"9ada1f640b91072b96ffed1fd469cbef62fab4a4b53817088c603c2a7111f6ff","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_35f5eb891275eba8d69849ee"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"1eafae518b5891319365312d64c151794c667f4f335152180e646ac22e8cf592","st":[31,700,3],"unstructured":"yes","semantic_type_hint":"ip_address"} */ /// Fixed literal upstream IP:port; no URL credentials or request-time destination.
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
"group#1eff1c97b1614d2f39defa9d54587058a4366c07a4067215317bb1f58742a1fb":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"1eff1c97b1614d2f39defa9d54587058a4366c07a4067215317bb1f58742a1fb","st":[1,1000,3],"unstructured":"no","targets":["method_result:configure#/methods/configure/returns/$defs/ProxyConfig/properties/enabled","method_result:start_proxy#/methods/start_proxy/returns/$defs/ProxyConfig/properties/enabled","method_result:stop_proxy#/methods/stop_proxy/returns/$defs/ProxyConfig/properties/enabled","state#/fields/proxies/field_type/json_schema/$defs/ProxyConfig/properties/enabled"]},
"group#c55ae2dec38e4fda8d259789aab2444d8a6f145f5ff63fd9a41b4f9f783dfd11":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_756866b158162bf4308d6a82_structured-v3_4","chunk_sha256":"c4448fce6954fe55dd23557a0bf173071b63017f890982846d25bd9b86af225d","source_sha256":"867fc4e8c0609089daccb9e2c2dc04e84e394cea1c1512dcb1b0ecdb3a7da75d","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/SECURITY.md","version_id":"ver_756866b158162bf4308d6a82"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"c55ae2dec38e4fda8d259789aab2444d8a6f145f5ff63fd9a41b4f9f783dfd11","st":[31,1000,3],"unstructured":"yes","targets":["method_result:configure#/methods/configure/returns/$defs/ProxyConfig/properties/bind_address","method_result:start_proxy#/methods/start_proxy/returns/$defs/ProxyConfig/properties/bind_address","method_result:stop_proxy#/methods/stop_proxy/returns/$defs/ProxyConfig/properties/bind_address","state#/fields/proxies/field_type/json_schema/$defs/ProxyConfig/properties/bind_address"]},
"group#0a254c09bec3fc670ea3b257596c435de08ec389bab8585d41e7f9ccbc8ac539":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_ffff43f05a7a24624fecd1f3_structured-v3_3","chunk_sha256":"266fd72fcd8f9e88a78bda6dbef7b6b0e93289ba01fe808d18d568676ff2db38","source_sha256":"ce95b3b3ea8de87c020ad4a91075241f6f863a77afe212ee828009830d6042d1","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_component_schema.json","version_id":"ver_ffff43f05a7a24624fecd1f3"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"0a254c09bec3fc670ea3b257596c435de08ec389bab8585d41e7f9ccbc8ac539","st":[50,1000,3],"unstructured":"no","targets":["method_result:configure#/methods/configure/returns/$defs/ProxyConfig/properties/port","method_result:start_proxy#/methods/start_proxy/returns/$defs/ProxyConfig/properties/port","method_result:stop_proxy#/methods/stop_proxy/returns/$defs/ProxyConfig/properties/port","state#/fields/proxies/field_type/json_schema/$defs/ProxyConfig/properties/port"]},
"group#d9382595830d17b232e7270947bb7979a259beb134d43bed842bf35c5dcfa765":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[90,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"d9382595830d17b232e7270947bb7979a259beb134d43bed842bf35c5dcfa765","st":[31,720,3],"unstructured":"yes","targets":["method_result:configure#/methods/configure/returns/$defs/ProxyConfig/properties/upstream","method_result:start_proxy#/methods/start_proxy/returns/$defs/ProxyConfig/properties/upstream","method_result:stop_proxy#/methods/stop_proxy/returns/$defs/ProxyConfig/properties/upstream","state#/fields/proxies/field_type/json_schema/$defs/ProxyConfig/properties/upstream"]},
"group#5ecea0a4321504000b80077c372f9e7225296796d118075ffad749002d6d6850":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[10,990],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"5ecea0a4321504000b80077c372f9e7225296796d118075ffad749002d6d6850","st":[59,590,3],"unstructured":"yes","targets":["method_result:configure#/methods/configure/returns/$defs/ProxyStatus/properties/config","method_result:start_proxy#/methods/start_proxy/returns/$defs/ProxyStatus/properties/config","method_result:stop_proxy#/methods/stop_proxy/returns/$defs/ProxyStatus/properties/config","state#/fields/proxies/field_type/json_schema/$defs/ProxyStatus/properties/config"]},
"group#6d7702b624dedba17bb997098a7dfb898932e49f511684067a8c2fe7de09b2f8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"6d7702b624dedba17bb997098a7dfb898932e49f511684067a8c2fe7de09b2f8","st":[1,910,3],"unstructured":"no","targets":["method_result:configure#/methods/configure/returns/$defs/ProxyStatus/properties/running","method_result:start_proxy#/methods/start_proxy/returns/$defs/ProxyStatus/properties/running","method_result:stop_proxy#/methods/stop_proxy/returns/$defs/ProxyStatus/properties/running","state#/fields/proxies/field_type/json_schema/$defs/ProxyStatus/properties/running"]},
"group#9129b991bf11c1fd9b451cbfd0536aa01b068fb3f5534fd7108119c9d7f5c688":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[100,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9129b991bf11c1fd9b451cbfd0536aa01b068fb3f5534fd7108119c9d7f5c688","st":[31,640,3],"unstructured":"yes","targets":["method_result:configure#/methods/configure/returns/$defs/ProxyStatus/properties/bound_address","method_result:start_proxy#/methods/start_proxy/returns/$defs/ProxyStatus/properties/bound_address","method_result:stop_proxy#/methods/stop_proxy/returns/$defs/ProxyStatus/properties/bound_address","state#/fields/proxies/field_type/json_schema/$defs/ProxyStatus/properties/bound_address"]},
"group#4972b7f32775a30cf6c437e2f01db1b88f53e249c9f15fcbbe7c6cd1ce04ab62":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_501fd17bf51db5d87b4098e1_structured-v2_1534","chunk_sha256":"e7870088c6156e509a7a7deb037db712221670b44d1c80cf85c24f9e93209537","source_sha256":"315eab4d8dab69940b20f818f476416be8b990eb18233a0e761b3126a53da626","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_501fd17bf51db5d87b4098e1"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"4972b7f32775a30cf6c437e2f01db1b88f53e249c9f15fcbbe7c6cd1ce04ab62","st":[50,1000,3],"unstructured":"no","targets":["method_input:start_proxy#/methods/start_proxy/args/properties/port"]},
"group#164c8aeba237b8f9ea3b0da8b399105bdf5649de9295eaf9e22553d42789984d":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_12dd515a3c8580167b322aff_structured-v3_2","chunk_sha256":"9ddde483c6303dceea812adf3e05579fff91d2430b50c6d4aead581d9ecc9d48","source_sha256":"7dd6adfa9f076fe3038a42160de1b0d8cee247823ca67ead2706acbff29dc490","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/cm/cm-7.md","version_id":"ver_12dd515a3c8580167b322aff"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"164c8aeba237b8f9ea3b0da8b399105bdf5649de9295eaf9e22553d42789984d","st":[1,1000,3],"unstructured":"no","targets":["method_input:configure#/methods/configure/args/properties/enabled"]},
"group#472bc8441d04962af7187d3d47827db74281859a89e8ad72ce8d07e4f25e9fa5":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_a4bf287e6c75ef47a792e631_structured-v2_2866","chunk_sha256":"e7870088c6156e509a7a7deb037db712221670b44d1c80cf85c24f9e93209537","source_sha256":"9324021d5d88aeb4ba8f52dd225321bbc64ccc52af0270f9c1b26f1be18ed8ea","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_a4bf287e6c75ef47a792e631"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"472bc8441d04962af7187d3d47827db74281859a89e8ad72ce8d07e4f25e9fa5","st":[50,1000,3],"unstructured":"no","targets":["method_input:configure#/methods/configure/args/properties/port"]},
"group#1eafae518b5891319365312d64c151794c667f4f335152180e646ac22e8cf592":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_35f5eb891275eba8d69849ee_structured-v2_4389","chunk_sha256":"0c3faec7cf632e353f7164c7187dc62ddaf560df3c5f079ef3bb090b1d24d534","source_sha256":"9ada1f640b91072b96ffed1fd469cbef62fab4a4b53817088c603c2a7111f6ff","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_35f5eb891275eba8d69849ee"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"1eafae518b5891319365312d64c151794c667f4f335152180e646ac22e8cf592","st":[31,700,3],"unstructured":"yes","targets":["method_input:configure#/methods/configure/args/properties/upstream"]},
"group#7fa746ad6fa80bb1895a70c3896884323684de0467c49e6892ca959b23ff2e76":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"infrastructure","ip":[20,980],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7fa746ad6fa80bb1895a70c3896884323684de0467c49e6892ca959b23ff2e76","st":[59,370,3],"unstructured":"yes","targets":["state#/fields/proxies"]},
"group#a8b5b247eb843bda7f711c1fc2ba60895e88eeb93ffe3b1d8ed4601317cb7e66":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"code_schema","ip":[60,940],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a8b5b247eb843bda7f711c1fc2ba60895e88eeb93ffe3b1d8ed4601317cb7e66","st":[65,570,3],"unstructured":"unresolved","targets":["state#/fields/proxies/field_type/json_schema"]},
"group#69abd5075614be29b5d843f87983f3e43916bdd500695c1e286c3431ad8dc010":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"code_schema","ip":[20,980],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"69abd5075614be29b5d843f87983f3e43916bdd500695c1e286c3431ad8dc010","st":[65,870,3],"unstructured":"unresolved","targets":["method_result:configure#/methods/configure/returns/$defs/ProxyConfig","method_result:start_proxy#/methods/start_proxy/returns/$defs/ProxyConfig","method_result:stop_proxy#/methods/stop_proxy/returns/$defs/ProxyConfig","state#/fields/proxies/field_type/json_schema/$defs/ProxyConfig"]},
"group#ae60893fa90bdb6892be1b72c5a212ad9fe667f96bef2d6a036f86c14d4c1d2a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"code_schema","ip":[20,980],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ae60893fa90bdb6892be1b72c5a212ad9fe667f96bef2d6a036f86c14d4c1d2a","st":[58,1000,2],"unstructured":"no","targets":["method_result:configure#/methods/configure/returns/$defs/ProxyConfig/additionalProperties","method_result:start_proxy#/methods/start_proxy/returns/$defs/ProxyConfig/additionalProperties","method_result:stop_proxy#/methods/stop_proxy/returns/$defs/ProxyConfig/additionalProperties","state#/fields/proxies/field_type/json_schema/$defs/ProxyConfig/additionalProperties"]},
"group#895998ded7c4d0c0f193da36d4c063183ce9360f439e14b0957f1ec2ff9ce142":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"code_schema","ip":[20,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"895998ded7c4d0c0f193da36d4c063183ce9360f439e14b0957f1ec2ff9ce142","st":[65,780,3],"unstructured":"unresolved","targets":["method_result:configure#/methods/configure/returns/$defs/ProxyStatus","method_result:start_proxy#/methods/start_proxy/returns/$defs/ProxyStatus","method_result:stop_proxy#/methods/stop_proxy/returns/$defs/ProxyStatus","state#/fields/proxies/field_type/json_schema/$defs/ProxyStatus"]},
"group#8392c8a992a531f048402939e329b7d90b7ee1da1ef4b61e083b7fed1e322a58":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"code_schema","ip":[20,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8392c8a992a531f048402939e329b7d90b7ee1da1ef4b61e083b7fed1e322a58","st":[58,1000,2],"unstructured":"no","targets":["method_result:configure#/methods/configure/returns/$defs/ProxyStatus/additionalProperties","method_result:start_proxy#/methods/start_proxy/returns/$defs/ProxyStatus/additionalProperties","method_result:stop_proxy#/methods/stop_proxy/returns/$defs/ProxyStatus/additionalProperties","state#/fields/proxies/field_type/json_schema/$defs/ProxyStatus/additionalProperties"]},
"group#51047e4702fdbb86cb712563f614e566337f235e8b1c2db429b600a1affd8240":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"infrastructure","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"51047e4702fdbb86cb712563f614e566337f235e8b1c2db429b600a1affd8240","st":[59,1000,2],"unstructured":"no","targets":["state#/fields/proxies/field_type/json_schema/additionalProperties"]},
"group#66fde28711f13c032cab035fbb982ce674082dbec5738ba51f2361cfc6838320":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"structural_metadata","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"66fde28711f13c032cab035fbb982ce674082dbec5738ba51f2361cfc6838320","st":[76,800,3],"unstructured":"no","targets":["state#/fields/revision"]},
"group#0555d0099bbef949c4e0a51ae1603f59ae9e7f6bd526e0681c41570801e28484":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"infrastructure","ip":[20,980],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0555d0099bbef949c4e0a51ae1603f59ae9e7f6bd526e0681c41570801e28484","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:configure#/methods/configure/args"]},
"group#3ae74ddc221ee49957521d3e03712ea17c670cf72c2a34e4edb33ba245048bf8":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"code_schema","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3ae74ddc221ee49957521d3e03712ea17c670cf72c2a34e4edb33ba245048bf8","st":[58,1000,2],"unstructured":"no","targets":["method_input:configure#/methods/configure/args/additionalProperties"]},
"group#97cfa914ccae263fdf0cf38802dcf15f368d73edb41215cc5bf0afc2392f25f3":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"infrastructure","ip":[10,990],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"97cfa914ccae263fdf0cf38802dcf15f368d73edb41215cc5bf0afc2392f25f3","st":[31,340,3],"unstructured":"yes","targets":["method_input:configure#/methods/configure/args/properties/bind_address"]},
"group#0fb5fc82691125a993ffcd8b8b3b1aeacc6de476a8a55046dd202ec762536625":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"infrastructure","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0fb5fc82691125a993ffcd8b8b3b1aeacc6de476a8a55046dd202ec762536625","st":[76,800,3],"unstructured":"no","targets":["method_input:configure#/methods/configure/args/properties/expected_revision"]},
"group#a29a3e73f55bbe07609a58968e05a14bc1340d7bd41a1b825eb1790c51d3358e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"infrastructure","ip":[20,990],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"a29a3e73f55bbe07609a58968e05a14bc1340d7bd41a1b825eb1790c51d3358e","st":[57,960,3],"unstructured":"yes","targets":["method_input:configure#/methods/configure/args/properties/name"]},
"group#54e055463f0da8a90e629810e220f3b9a30b54c787bef881fbf4aee80c3fc1bf":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"infrastructure","ip":[20,980],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"54e055463f0da8a90e629810e220f3b9a30b54c787bef881fbf4aee80c3fc1bf","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:configure#/methods/configure/returns"]},
"group#e28e985ef9695fa76f3480488b0883f207093ad31459da0b58e27fb9ad30ec3c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"code_schema","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e28e985ef9695fa76f3480488b0883f207093ad31459da0b58e27fb9ad30ec3c","st":[58,1000,2],"unstructured":"no","targets":["method_result:configure#/methods/configure/returns/additionalProperties"]},
"group#4d3c3f0ef8eb46641de568349a7f8376b1163a1127a21128a3c602b3f676897e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"infrastructure","ip":[30,970],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"4d3c3f0ef8eb46641de568349a7f8376b1163a1127a21128a3c602b3f676897e","st":[57,930,3],"unstructured":"yes","targets":["method_result:configure#/methods/configure/returns/properties/name"]},
"group#4aa686e4d2d587a32851750ce7a8989eba2979cc92a91d1061bd7cb005e54c82":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"structural_metadata","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4aa686e4d2d587a32851750ce7a8989eba2979cc92a91d1061bd7cb005e54c82","st":[76,700,3],"unstructured":"no","targets":["method_result:configure#/methods/configure/returns/properties/revision"]},
"group#600597699453dcb256c24cb8f6995731e1fb7987a515816cb9009ff56fadf644":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"600597699453dcb256c24cb8f6995731e1fb7987a515816cb9009ff56fadf644","st":[64,960,1],"unstructured":"no","targets":["method_result:configure#/methods/configure/returns/properties/status"]},
"group#2e93a3773c9df61850445a3ae29a373a2c4077634a5535be7d001e2d698b9871":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"infrastructure","ip":[20,980],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2e93a3773c9df61850445a3ae29a373a2c4077634a5535be7d001e2d698b9871","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:start_proxy#/methods/start_proxy/args"]},
"group#ff04db590e4a30bbc9785aacc6867bd1713e4e9dde20978cc3a1e8b73ff4e8b3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"code_schema","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ff04db590e4a30bbc9785aacc6867bd1713e4e9dde20978cc3a1e8b73ff4e8b3","st":[58,1000,2],"unstructured":"no","targets":["method_input:start_proxy#/methods/start_proxy/args/additionalProperties"]},
"group#aaed99bcc30cf86ea3738af7f765fcbe5d1bff19047d84ab1ff15b4e3b4fcb31":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"aaed99bcc30cf86ea3738af7f765fcbe5d1bff19047d84ab1ff15b4e3b4fcb31","st":[76,690,3],"unstructured":"no","targets":["method_input:start_proxy#/methods/start_proxy/args/properties/expected_revision"]},
"group#c24fa66ba80a38cbb6d911a1809df7f30f6b503e428c77f1ed096add16aca32d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[20,980],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"c24fa66ba80a38cbb6d911a1809df7f30f6b503e428c77f1ed096add16aca32d","st":[57,970,3],"unstructured":"yes","targets":["method_input:start_proxy#/methods/start_proxy/args/properties/name"]},
"group#9b689454fd29155370968ba712a98bd39e74988ccf0d58d3eafcf5f624a974ae":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"code_schema","ip":[20,980],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9b689454fd29155370968ba712a98bd39e74988ccf0d58d3eafcf5f624a974ae","st":[65,1000,2],"unstructured":"no","targets":["method_result:start_proxy#/methods/start_proxy/returns"]},
"group#8bd9278dc91f89bb95312332ac158f34b13740e23160aeb106b89f6ab7590b20":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_2cce6fbde62d2997efd282ad_structured-v3_28","chunk_sha256":"786a3e282618266a4a6e7bedfd1e2b9a4399d46e020d6c5a8e1f07367c1247ff","source_sha256":"4f9e277a177adbcca9527612ce450a33dc6096773fa229d413d801d196c61985","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_assessment-results_schema.json","version_id":"ver_2cce6fbde62d2997efd282ad"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"8bd9278dc91f89bb95312332ac158f34b13740e23160aeb106b89f6ab7590b20","st":[58,1000,2],"unstructured":"no","targets":["method_result:start_proxy#/methods/start_proxy/returns/additionalProperties"]},
"group#03e915376e403b3ddcfde71c99b742bedf15159d3943a15303ff7ab52e2d005b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"infrastructure","ip":[30,970],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"03e915376e403b3ddcfde71c99b742bedf15159d3943a15303ff7ab52e2d005b","st":[57,960,3],"unstructured":"yes","targets":["method_result:start_proxy#/methods/start_proxy/returns/properties/name"]},
"group#0ca5bc69f7e638dd813d55046870a12232bad97393d18e23cd60be37d56f527c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0ca5bc69f7e638dd813d55046870a12232bad97393d18e23cd60be37d56f527c","st":[76,720,3],"unstructured":"no","targets":["method_result:start_proxy#/methods/start_proxy/returns/properties/revision"]},
"group#a1376a2efedd38d6406fc7e5e5e266a5c8b43184c398234f3ffa880a831db909":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"a1376a2efedd38d6406fc7e5e5e266a5c8b43184c398234f3ffa880a831db909","st":[64,960,1],"unstructured":"no","targets":["method_result:start_proxy#/methods/start_proxy/returns/properties/status"]},
"group#24038606b6b493fee36ee3f611177d9ef131b634f7af01d1a08ad8bc525ac56a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"code_schema","ip":[20,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"24038606b6b493fee36ee3f611177d9ef131b634f7af01d1a08ad8bc525ac56a","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:stop_proxy#/methods/stop_proxy/args"]},
"group#304198fe2923f0334c0dfd954c540b038bb6f7f683e7ae8ef6e6b9e572afbeab":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"code_schema","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"304198fe2923f0334c0dfd954c540b038bb6f7f683e7ae8ef6e6b9e572afbeab","st":[58,1000,2],"unstructured":"no","targets":["method_input:stop_proxy#/methods/stop_proxy/args/additionalProperties"]},
"group#968ac694e2230a66f67465d07e2029b6acb8157e44c76cfdd0fc862865170de0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"968ac694e2230a66f67465d07e2029b6acb8157e44c76cfdd0fc862865170de0","st":[76,730,3],"unstructured":"no","targets":["method_input:stop_proxy#/methods/stop_proxy/args/properties/expected_revision"]},
"group#75bac57312c4dbd34a88c871ec93ab288dadc7168cda81b241892be702807731":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[30,980],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"75bac57312c4dbd34a88c871ec93ab288dadc7168cda81b241892be702807731","st":[57,960,3],"unstructured":"yes","targets":["method_input:stop_proxy#/methods/stop_proxy/args/properties/name"]},
"group#b32509ae4214857d212f7b182c3cda015a9a9f2fc5a0906ff0a5ffaca2d2a8fd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"code_schema","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b32509ae4214857d212f7b182c3cda015a9a9f2fc5a0906ff0a5ffaca2d2a8fd","st":[65,1000,2],"unstructured":"yes","targets":["method_result:stop_proxy#/methods/stop_proxy/returns"]},
"group#b6e32cce16f811eee2a72dc61745acc2a4083f049029795b90c560c1360576a5":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"code_schema","ip":[40,960],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b6e32cce16f811eee2a72dc61745acc2a4083f049029795b90c560c1360576a5","st":[58,1000,2],"unstructured":"no","targets":["method_result:stop_proxy#/methods/stop_proxy/returns/additionalProperties"]},
"group#4fafb8ebafae76079b5f386d04d3b670c49d982cd25085808ef0664ae99bbba6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[20,980],"pii":[150,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4fafb8ebafae76079b5f386d04d3b670c49d982cd25085808ef0664ae99bbba6","st":[57,900,3],"unstructured":"yes","targets":["method_result:stop_proxy#/methods/stop_proxy/returns/properties/name"]},
"group#8e4b925a8c39664956f479fe888c02801b364e59d7ad0cf6e01fe22226af1e73":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8e4b925a8c39664956f479fe888c02801b364e59d7ad0cf6e01fe22226af1e73","st":[76,690,3],"unstructured":"no","targets":["method_result:stop_proxy#/methods/stop_proxy/returns/properties/revision"]},
"group#d2e6a286a207eae3b5316fd0cac8d8976ff69381f4320f26e7ad59129661457d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"d2e6a286a207eae3b5316fd0cac8d8976ff69381f4320f26e7ad59129661457d","st":[64,960,1],"unstructured":"unresolved","targets":["method_result:stop_proxy#/methods/stop_proxy/returns/properties/status"]}
}"####,
    }
}
// End source-owned Jev field context.
