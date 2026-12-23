//! A.N.N.A. Scribe façade over the single decoy WireGuard kernel owner.

use anyhow::Result;
use async_trait::async_trait;
use op_state::{ApplyResult, Checkpoint, PluginCapabilities, StateDiff, StatePlugin};
use op_state_store::{CapabilityDecl, PluginSchema, SideEffect};
use serde::{Deserialize, Serialize};
use simd_json::OwnedValue as Value;
use std::collections::BTreeMap;

use super::plugin_scaffold_helpers::method_decl_from_schemars_with_output;
use super::wireguard::{WireGuardDeviceConfig, WireGuardInterface};

const PLUGIN_NAME: &str = "wg_opdbus";
const PLUGIN_VERSION: &str = "2.0.0";
const PLUGIN_CATEGORY: &str = "network";
const PLUGIN_DESCRIPTION: &str = "A.N.N.A. Scribe identity binding on the decoy WireGuard owner";
const PLUGIN_DISPLAY_NAME: &str = "A.N.N.A. Scribe WireGuard Identity";

pub const ANNA_SCRIBE_PRINCIPAL_ID: &str = "did:op:service:anna-scribe";
pub const ANNA_SCRIBE_PERSONA_ID: &str = "anna-scribe";
pub const ANNA_SCRIBE_EMAIL: &str = "anna.scribe@3tched.com";
pub const ANNA_SCRIBE_PLUGIN_REF: &str = PLUGIN_NAME;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, schemars::JsonSchema)]
pub struct AnnaScribeServicePersona {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_4718","chunk_sha256":"722a8f89dd67a9cb28b773cf8fd7a59214355d440caa653b25e27127d0400ddb","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"189fc070be2518af5d7070eb4bbfea24b1584f953760745015d516fdacc6e611","unstructured":"yes"} */ principal_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_3854","chunk_sha256":"722a8f89dd67a9cb28b773cf8fd7a59214355d440caa653b25e27127d0400ddb","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"d7ffd3c174c53f17802aee3c285a37c77c0224d9ec355f0363a87d485fb6b970","unstructured":"yes"} */ persona_id: String,
    /* x-3tched-field-context: {"direct_pii":"yes","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_35f5eb891275eba8d69849ee_structured-v2_4561","chunk_sha256":"4e2a995d3d040b30a5a8be71ff4da0ecb5dd5246c2e0cc206ba444a4b01cd89d","source_sha256":"9ada1f640b91072b96ffed1fd469cbef62fab4a4b53817088c603c2a7111f6ff","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_35f5eb891275eba8d69849ee"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"b34e017984e5a7291fb3b6daa4c52437cd060ea168cc9178f37c49da0f80d54b","unstructured":"yes"} */ email: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"c847bd0d1bb113a348c5431a4fd7d762cc64a990ee876104a7a333b2de76c305","unstructured":"yes"} */ plugin_ref: String,
}

impl Default for AnnaScribeServicePersona {
    fn default() -> Self {
        Self {
            principal_id: ANNA_SCRIBE_PRINCIPAL_ID.into(),
            persona_id: ANNA_SCRIBE_PERSONA_ID.into(),
            email: ANNA_SCRIBE_EMAIL.into(),
            plugin_ref: ANNA_SCRIBE_PLUGIN_REF.into(),
        }
    }
}

impl<'de> Deserialize<'de> for AnnaScribeServicePersona {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct WireIdentity {
            principal_id: String,
            persona_id: String,
            email: String,
            plugin_ref: String,
        }
        let supplied = WireIdentity::deserialize(deserializer)?;
        if supplied.principal_id != ANNA_SCRIBE_PRINCIPAL_ID
            || supplied.persona_id != ANNA_SCRIBE_PERSONA_ID
            || supplied.email != ANNA_SCRIBE_EMAIL
            || supplied.plugin_ref != ANNA_SCRIBE_PLUGIN_REF
        {
            return Err(serde::de::Error::custom(
                "A.N.N.A. Scribe service-persona identity is immutable",
            ));
        }
        Ok(Self::default())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(extend("x-immutable-paths" = ["/service_persona"]))]
pub struct WgOpdbusState {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"48595da79d2e5a6487945324d58c1e62d824d0175cbc238ed04011f358d295bf","unstructured":"unresolved"} */ #[serde(default)]
    #[schemars(extend("readOnly" = true))]
    pub service_persona: AnnaScribeServicePersona,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"79c08cce00461988e806e5de6fd6442d6dd3369fe0b9a308f00c744d7df6a026","unstructured":"yes"} */ pub interface: Option<WireGuardInterface>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d2792b6e37db459377dd62147b0c47f6a1b1946c1b80b237cf953e000664d7fb","unstructured":"yes"} */ #[serde(default)]
    #[schemars(extend("x-opdbus-exact-json-schema" = true))]
    pub addresses: Vec<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"969f4341499f79953aabd7fcf8ecd8e507232fec7144ef1c77c6f667c5003429","unstructured":"no"} */ pub mtu: Option<u32>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ddcebe15700333aabce0cb0e47ab580cbf51cc1374bc9371bacf2b4c5be27789","unstructured":"no"} */ pub admin_up: bool,
}

/// Complete native projection for the shared decoy WireGuard owner.
///
/// Every allowlisted interface has an entry. An absent kernel interface is
/// represented by a default status whose `interface` is `None`, so consumers
/// can distinguish known absence from an omitted sibling.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(
    extend("x-immutable-paths" = ["/service_persona"]),
    extend("x-opdbus-exact-json-schema" = true)
)]
pub struct WgOpdbusAggregateState {
    #[serde(default)]
    #[schemars(extend("readOnly" = true))]
    pub service_persona: AnnaScribeServicePersona,
    #[serde(default)]
    #[schemars(extend("x-opdbus-exact-json-schema" = true))]
    pub interfaces: BTreeMap<String, WgOpdbusState>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateInterfaceInput {
    pub interface_name: String,
    #[serde(default)]
    #[schemars(extend("x-opdbus-exact-json-schema" = true))]
    pub addresses: Vec<String>,
    #[serde(default)]
    pub mtu: Option<u32>,
    #[serde(default)]
    #[schemars(extend("x-opdbus-exact-json-schema" = true))]
    pub device: WireGuardDeviceConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetStatusInput {
    pub interface_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct CreateInterfaceOutput {
    pub status: WgOpdbusState,
}

pub type WgOpdbusStatusOutput = WgOpdbusState;

#[derive(Debug, Clone, Default)]
pub struct WgOpdbusPlugin;
impl WgOpdbusPlugin {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl StatePlugin for WgOpdbusPlugin {
    fn name(&self) -> &str {
        PLUGIN_NAME
    }
    fn version(&self) -> &str {
        PLUGIN_VERSION
    }
    fn schema(&self) -> Option<PluginSchema> {
        Some(wg_opdbus_schema().subsidiary(|capability| matches!(capability, "wg_opdbus.read")))
    }
    async fn calculate_diff(&self, _current: &Value, _desired: &Value) -> Result<StateDiff> {
        anyhow::bail!("wg_opdbus is owned by the authenticated decoy D-Bus service")
    }
    async fn apply_state(&self, _diff: &StateDiff) -> Result<ApplyResult> {
        anyhow::bail!("wg_opdbus is owned by the authenticated decoy D-Bus service")
    }
    async fn verify_state(&self, _desired: &Value) -> Result<bool> {
        anyhow::bail!("wg_opdbus verification requires decoy kernel readback")
    }
    async fn create_checkpoint(&self) -> Result<Checkpoint> {
        anyhow::bail!("wg_opdbus checkpointing is not supported")
    }
    async fn rollback(&self, _checkpoint: &Checkpoint) -> Result<()> {
        anyhow::bail!("wg_opdbus rollback is not supported")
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

pub(crate) fn wg_opdbus_schema() -> PluginSchema {
    let root = serde_json::to_value(schemars::schema_for!(WgOpdbusAggregateState))
        .expect("schema serializes");
    let mut schema = super::schemars_adapter::plugin_schema_from_json(
        PLUGIN_NAME,
        PLUGIN_VERSION,
        PLUGIN_DESCRIPTION,
        &root,
    );
    schema.category = PLUGIN_CATEGORY.into();
    schema.display_name = Some(PLUGIN_DISPLAY_NAME.into());
    schema.dependencies.push("wireguard".into());
    schema.methods.insert(
        "create_interface".into(),
        method_decl_from_schemars_with_output::<CreateInterfaceInput, CreateInterfaceOutput>(
            "create_interface",
            SideEffect::Mutation,
            false,
            "wg_opdbus.invoke",
            "mut.network.wg-opdbus.interface.create@v2",
        ),
    );
    schema.methods.insert(
        "get_status".into(),
        method_decl_from_schemars_with_output::<GetStatusInput, WgOpdbusStatusOutput>(
            "get_status",
            SideEffect::Read,
            true,
            "wg_opdbus.read",
            "obs.network.wg-opdbus.status.get@v2",
        ),
    );
    schema.example = Some({
        let mut bytes =
            serde_json::to_vec(&WgOpdbusAggregateState::default()).expect("default serializes");
        simd_json::to_owned_value(&mut bytes).expect("default is JSON")
    });
    schema.capabilities.insert(
        "wg_opdbus.invoke".into(),
        CapabilityDecl {
            id: "wg_opdbus.invoke".into(),
            description: "Grants: create_interface.".into(),
        },
    );
    schema.capabilities.insert(
        "wg_opdbus.read".into(),
        CapabilityDecl {
            id: "wg_opdbus.read".into(),
            description: "Grants: get_status.".into(),
        },
    );
    schema
}

inventory::submit! { crate::default_registry::PluginReg::new(PLUGIN_NAME, |_ctx| std::sync::Arc::new(WgOpdbusPlugin::new())) }

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn canonical_service_persona_is_immutable() {
        let identity = serde_json::to_value(AnnaScribeServicePersona::default()).unwrap();
        assert_eq!(identity["principal_id"], ANNA_SCRIBE_PRINCIPAL_ID);
        let mut changed = identity;
        changed["email"] = serde_json::json!("caller@example.invalid");
        assert!(serde_json::from_value::<AnnaScribeServicePersona>(changed).is_err());
    }
    #[test]
    fn retired_netmaker_and_config_path_fields_are_absent() {
        let schema = wg_opdbus_schema();
        let input = serde_json::to_value(&schema.methods["create_interface"].args).unwrap();
        let text = input.to_string();
        assert!(!text.contains("netmaker"));
        assert!(!text.contains("config_path"));
        assert_eq!(schema.immutable_paths, vec!["/service_persona"]);
    }

    #[test]
    fn state_schema_is_an_exact_aggregate_while_method_outputs_remain_per_interface() {
        let schema = wg_opdbus_schema();
        let interfaces = serde_json::to_value(&schema.fields["interfaces"]).unwrap();
        assert!(
            interfaces
                .to_string()
                .contains("x-opdbus-exact-json-schema")
        );

        let output = serde_json::to_value(&schema.methods["get_status"].returns).unwrap();
        assert!(output.to_string().contains("interface"));
        assert!(!output.to_string().contains("interfaces"));
    }
}

// Source-owned Jev field context. Candidate classifications require review.
inventory::submit! {
    op_blob::field_context::PluginFieldContexts {
        plugin_id: "wg_opdbus",
        contract_sha256: "3df89134b11bdd16a3c46e0929ff47672374b43f654a98d6c3f19761aa213c1d",
        annotations_json: r####"{
"group#189fc070be2518af5d7070eb4bbfea24b1584f953760745015d516fdacc6e611":{"direct_pii":"unresolved","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_4718","chunk_sha256":"722a8f89dd67a9cb28b773cf8fd7a59214355d440caa653b25e27127d0400ddb","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"189fc070be2518af5d7070eb4bbfea24b1584f953760745015d516fdacc6e611","unstructured":"yes","targets":["method_result:create_interface#/methods/create_interface/returns/$defs/AnnaScribeServicePersona/properties/principal_id","method_result:get_status#/methods/get_status/returns/$defs/AnnaScribeServicePersona/properties/principal_id","state#/fields/interfaces/field_type/json_schema/$defs/AnnaScribeServicePersona/properties/principal_id"]},
"group#d7ffd3c174c53f17802aee3c285a37c77c0224d9ec355f0363a87d485fb6b970":{"direct_pii":"unresolved","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_3854","chunk_sha256":"722a8f89dd67a9cb28b773cf8fd7a59214355d440caa653b25e27127d0400ddb","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"d7ffd3c174c53f17802aee3c285a37c77c0224d9ec355f0363a87d485fb6b970","unstructured":"yes","targets":["method_result:create_interface#/methods/create_interface/returns/$defs/AnnaScribeServicePersona/properties/persona_id","method_result:get_status#/methods/get_status/returns/$defs/AnnaScribeServicePersona/properties/persona_id","state#/fields/interfaces/field_type/json_schema/$defs/AnnaScribeServicePersona/properties/persona_id"]},
"group#b34e017984e5a7291fb3b6daa4c52437cd060ea168cc9178f37c49da0f80d54b":{"direct_pii":"yes","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_35f5eb891275eba8d69849ee_structured-v2_4561","chunk_sha256":"4e2a995d3d040b30a5a8be71ff4da0ecb5dd5246c2e0cc206ba444a4b01cd89d","source_sha256":"9ada1f640b91072b96ffed1fd469cbef62fab4a4b53817088c603c2a7111f6ff","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_35f5eb891275eba8d69849ee"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"b34e017984e5a7291fb3b6daa4c52437cd060ea168cc9178f37c49da0f80d54b","unstructured":"yes","targets":["method_result:create_interface#/methods/create_interface/returns/$defs/AnnaScribeServicePersona/properties/email","method_result:get_status#/methods/get_status/returns/$defs/AnnaScribeServicePersona/properties/email","state#/fields/interfaces/field_type/json_schema/$defs/AnnaScribeServicePersona/properties/email"]},
"group#c847bd0d1bb113a348c5431a4fd7d762cc64a990ee876104a7a333b2de76c305":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"c847bd0d1bb113a348c5431a4fd7d762cc64a990ee876104a7a333b2de76c305","unstructured":"yes","targets":["method_result:create_interface#/methods/create_interface/returns/$defs/AnnaScribeServicePersona/properties/plugin_ref","method_result:get_status#/methods/get_status/returns/$defs/AnnaScribeServicePersona/properties/plugin_ref","state#/fields/interfaces/field_type/json_schema/$defs/AnnaScribeServicePersona/properties/plugin_ref"]},
"group#48595da79d2e5a6487945324d58c1e62d824d0175cbc238ed04011f358d295bf":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"48595da79d2e5a6487945324d58c1e62d824d0175cbc238ed04011f358d295bf","unstructured":"unresolved","targets":["method_result:create_interface#/methods/create_interface/returns/$defs/WgOpdbusState/properties/service_persona","state#/fields/interfaces/field_type/json_schema/$defs/WgOpdbusState/properties/service_persona"]},
"group#79c08cce00461988e806e5de6fd6442d6dd3369fe0b9a308f00c744d7df6a026":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"79c08cce00461988e806e5de6fd6442d6dd3369fe0b9a308f00c744d7df6a026","unstructured":"yes","targets":["method_result:create_interface#/methods/create_interface/returns/$defs/WgOpdbusState/properties/interface","state#/fields/interfaces/field_type/json_schema/$defs/WgOpdbusState/properties/interface"]},
"group#d2792b6e37db459377dd62147b0c47f6a1b1946c1b80b237cf953e000664d7fb":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d2792b6e37db459377dd62147b0c47f6a1b1946c1b80b237cf953e000664d7fb","unstructured":"yes","targets":["method_result:create_interface#/methods/create_interface/returns/$defs/WgOpdbusState/properties/addresses","state#/fields/interfaces/field_type/json_schema/$defs/WgOpdbusState/properties/addresses"]},
"group#969f4341499f79953aabd7fcf8ecd8e507232fec7144ef1c77c6f667c5003429":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"969f4341499f79953aabd7fcf8ecd8e507232fec7144ef1c77c6f667c5003429","unstructured":"no","targets":["method_result:create_interface#/methods/create_interface/returns/$defs/WgOpdbusState/properties/mtu","state#/fields/interfaces/field_type/json_schema/$defs/WgOpdbusState/properties/mtu"]},
"group#ddcebe15700333aabce0cb0e47ab580cbf51cc1374bc9371bacf2b4c5be27789":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ddcebe15700333aabce0cb0e47ab580cbf51cc1374bc9371bacf2b4c5be27789","unstructured":"no","targets":["method_result:create_interface#/methods/create_interface/returns/$defs/WgOpdbusState/properties/admin_up","state#/fields/interfaces/field_type/json_schema/$defs/WgOpdbusState/properties/admin_up"]},
"group#ca78119de8df80183f9833a719679c199a2da1e49102fd3b7831640742752781":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ca78119de8df80183f9833a719679c199a2da1e49102fd3b7831640742752781","unstructured":"unresolved","targets":["state#/fields/interfaces"]},
"group#c4ce419f3dee3e0887a7890446011834e3cb4559603decb93b73df92c8144e2f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c4ce419f3dee3e0887a7890446011834e3cb4559603decb93b73df92c8144e2f","unstructured":"yes","targets":["state#/fields/interfaces/field_type/json_schema"]},
"group#d472ccb754d68a03852aeb73cac6f8988c6a22800e80f8d44387a76677061661":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"d472ccb754d68a03852aeb73cac6f8988c6a22800e80f8d44387a76677061661","unstructured":"yes","targets":["method_result:create_interface#/methods/create_interface/returns/$defs/AnnaScribeServicePersona","method_result:get_status#/methods/get_status/returns/$defs/AnnaScribeServicePersona","state#/fields/interfaces/field_type/json_schema/$defs/AnnaScribeServicePersona"]},
"group#c3f235c15fb6038db71bf1b99d27f87fee240b4cc39509b2d1caf6b1aef01501":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c3f235c15fb6038db71bf1b99d27f87fee240b4cc39509b2d1caf6b1aef01501","unstructured":"yes","targets":["method_result:create_interface#/methods/create_interface/returns/$defs/WgOpdbusState","state#/fields/interfaces/field_type/json_schema/$defs/WgOpdbusState"]},
"group#dc4bbb0e76f07ee242c8d820c0d00984b6290c201c72028a9eae0f9f019e56c8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dc4bbb0e76f07ee242c8d820c0d00984b6290c201c72028a9eae0f9f019e56c8","unstructured":"no","targets":["method_result:create_interface#/methods/create_interface/returns/$defs/WgOpdbusState/additionalProperties","state#/fields/interfaces/field_type/json_schema/$defs/WgOpdbusState/additionalProperties"]},
"group#3b12ffa2c7d17c118a6c08da5cba3e603a667e62f4cba7d79f0bfea6544a0e0a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3b12ffa2c7d17c118a6c08da5cba3e603a667e62f4cba7d79f0bfea6544a0e0a","unstructured":"yes","targets":["method_result:create_interface#/methods/create_interface/returns/$defs/WgOpdbusState/properties/addresses/items","state#/fields/interfaces/field_type/json_schema/$defs/WgOpdbusState/properties/addresses/items"]},
"group#95839996105995bb26e45ae5b660f196a82a24c7f2825d5c9d8bdac8d09904fc":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"95839996105995bb26e45ae5b660f196a82a24c7f2825d5c9d8bdac8d09904fc","unstructured":"no","targets":["method_result:create_interface#/methods/create_interface/returns/$defs/WgOpdbusState/properties/interface/anyOf/0","state#/fields/interfaces/field_type/json_schema/$defs/WgOpdbusState/properties/interface/anyOf/0"]},
"group#f51fabccdf7644c33ef41e9a026ea41f132e2154a765fcca4293791c4415f4f2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f51fabccdf7644c33ef41e9a026ea41f132e2154a765fcca4293791c4415f4f2","unstructured":"no","targets":["method_result:create_interface#/methods/create_interface/returns/$defs/WgOpdbusState/properties/interface/anyOf/1","state#/fields/interfaces/field_type/json_schema/$defs/WgOpdbusState/properties/interface/anyOf/1"]},
"group#ea56e4b5cc0420e5dbc24fe793bc11858a0c910d5231e2bfe524b6fe1bc492c5":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ea56e4b5cc0420e5dbc24fe793bc11858a0c910d5231e2bfe524b6fe1bc492c5","unstructured":"no","targets":["method_result:create_interface#/methods/create_interface/returns/$defs/WireGuardInterface","method_result:get_status#/methods/get_status/returns/$defs/WireGuardInterface","state#/fields/interfaces/field_type/json_schema/$defs/WireGuardInterface"]},
"group#88d8be76a5b8ccb03b4b944ea113fe680098af1ab69ce303cfb2674cfcc63500":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"88d8be76a5b8ccb03b4b944ea113fe680098af1ab69ce303cfb2674cfcc63500","unstructured":"no","targets":["method_result:create_interface#/methods/create_interface/returns/$defs/WireGuardInterface/additionalProperties","method_result:get_status#/methods/get_status/returns/$defs/WireGuardInterface/additionalProperties","state#/fields/interfaces/field_type/json_schema/$defs/WireGuardInterface/additionalProperties"]},
"group#2aa3602db4296506ed9fa18df6673baafe0c179a9a7ff325a81220b55f3f230b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"2aa3602db4296506ed9fa18df6673baafe0c179a9a7ff325a81220b55f3f230b","unstructured":"no","targets":["method_result:create_interface#/methods/create_interface/returns/$defs/WireGuardInterface/properties/fwmark","method_result:get_status#/methods/get_status/returns/$defs/WireGuardInterface/properties/fwmark","state#/fields/interfaces/field_type/json_schema/$defs/WireGuardInterface/properties/fwmark"]},
"group#9a7a92632c9167f0c2c01a0c567e66adfd3e6c160a1ef4518ba300a5e950c2c0":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"9a7a92632c9167f0c2c01a0c567e66adfd3e6c160a1ef4518ba300a5e950c2c0","unstructured":"no","targets":["method_result:create_interface#/methods/create_interface/returns/$defs/WireGuardInterface/properties/listen_port","method_result:get_status#/methods/get_status/returns/$defs/WireGuardInterface/properties/listen_port","state#/fields/interfaces/field_type/json_schema/$defs/WireGuardInterface/properties/listen_port"]},
"group#abef5079bc35fd615862566f8a1dd256325de81d27e31b82b0535317da690cbe":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"abef5079bc35fd615862566f8a1dd256325de81d27e31b82b0535317da690cbe","unstructured":"yes","targets":["method_result:create_interface#/methods/create_interface/returns/$defs/WireGuardInterface/properties/name","method_result:get_status#/methods/get_status/returns/$defs/WireGuardInterface/properties/name","state#/fields/interfaces/field_type/json_schema/$defs/WireGuardInterface/properties/name"]},
"group#c77c5a8ca4330cf20992c61c3b44c642e40e3d251e735084d77de8d2ab846fc0":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c77c5a8ca4330cf20992c61c3b44c642e40e3d251e735084d77de8d2ab846fc0","unstructured":"yes","targets":["method_result:create_interface#/methods/create_interface/returns/$defs/WireGuardInterface/properties/peers","method_result:get_status#/methods/get_status/returns/$defs/WireGuardInterface/properties/peers","state#/fields/interfaces/field_type/json_schema/$defs/WireGuardInterface/properties/peers"]},
"group#8288b37529946d9d12d4709f717472c99e338e8ec7e42dde840a22005f0dc17f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8288b37529946d9d12d4709f717472c99e338e8ec7e42dde840a22005f0dc17f","unstructured":"unresolved","targets":["method_result:create_interface#/methods/create_interface/returns/$defs/WireGuardInterface/properties/peers/items","method_result:get_status#/methods/get_status/returns/$defs/WireGuardInterface/properties/peers/items","state#/fields/interfaces/field_type/json_schema/$defs/WireGuardInterface/properties/peers/items"]},
"group#a7bf7ab924d4331b5bb07beb2bbdaf2a11488182c0a530a0f1b024562435af14":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_57","chunk_sha256":"a41d878fbde323acf52b92695dc17bdf1b584ff8f8f0973fb30427640262d62d","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"a7bf7ab924d4331b5bb07beb2bbdaf2a11488182c0a530a0f1b024562435af14","unstructured":"yes","targets":["method_result:create_interface#/methods/create_interface/returns/$defs/WireGuardInterface/properties/public_key","method_result:get_status#/methods/get_status/returns/$defs/WireGuardInterface/properties/public_key","state#/fields/interfaces/field_type/json_schema/$defs/WireGuardInterface/properties/public_key"]},
"group#2a8758303473192e217a26b6d25fa0ce5a14cd98757d254cb3ca522c8365320a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2a8758303473192e217a26b6d25fa0ce5a14cd98757d254cb3ca522c8365320a","unstructured":"no","targets":["method_result:create_interface#/methods/create_interface/returns/$defs/WireGuardPeer","method_result:get_status#/methods/get_status/returns/$defs/WireGuardPeer","state#/fields/interfaces/field_type/json_schema/$defs/WireGuardPeer"]},
"group#841f5f1ad7cb508f48f4a73d70188f24854efe0b6def5310b4d15490b494de9a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"841f5f1ad7cb508f48f4a73d70188f24854efe0b6def5310b4d15490b494de9a","unstructured":"no","targets":["method_result:create_interface#/methods/create_interface/returns/$defs/WireGuardPeer/additionalProperties","method_result:get_status#/methods/get_status/returns/$defs/WireGuardPeer/additionalProperties","state#/fields/interfaces/field_type/json_schema/$defs/WireGuardPeer/additionalProperties"]},
"group#c253c2b09f18687d4b72447c841cef3de38ddec86d95fdd0624f1b2696835c16":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"c253c2b09f18687d4b72447c841cef3de38ddec86d95fdd0624f1b2696835c16","unstructured":"yes","targets":["method_result:create_interface#/methods/create_interface/returns/$defs/WireGuardPeer/properties/allowed_ips","method_result:get_status#/methods/get_status/returns/$defs/WireGuardPeer/properties/allowed_ips","state#/fields/interfaces/field_type/json_schema/$defs/WireGuardPeer/properties/allowed_ips"]},
"group#61c2902feaae3458566d69c284c65c3fca8be215db49a9f1bbaebec2e7e1b466":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"61c2902feaae3458566d69c284c65c3fca8be215db49a9f1bbaebec2e7e1b466","unstructured":"yes","targets":["method_result:create_interface#/methods/create_interface/returns/$defs/WireGuardPeer/properties/allowed_ips/items","method_result:get_status#/methods/get_status/returns/$defs/WireGuardPeer/properties/allowed_ips/items","state#/fields/interfaces/field_type/json_schema/$defs/WireGuardPeer/properties/allowed_ips/items"]},
"group#c2a38cb61099797afc7e8611a392cefa704b8ffc0223d0e50a3c0c172c2df681":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"c2a38cb61099797afc7e8611a392cefa704b8ffc0223d0e50a3c0c172c2df681","unstructured":"yes","targets":["method_result:create_interface#/methods/create_interface/returns/$defs/WireGuardPeer/properties/endpoint","method_result:get_status#/methods/get_status/returns/$defs/WireGuardPeer/properties/endpoint","state#/fields/interfaces/field_type/json_schema/$defs/WireGuardPeer/properties/endpoint"]},
"group#c46bc4cc4958eb9e3dd62fd943f6e0986d6d749d8c1c287dda0747dca5882eb2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"c46bc4cc4958eb9e3dd62fd943f6e0986d6d749d8c1c287dda0747dca5882eb2","unstructured":"no","targets":["method_result:create_interface#/methods/create_interface/returns/$defs/WireGuardPeer/properties/latest_handshake_unix","method_result:get_status#/methods/get_status/returns/$defs/WireGuardPeer/properties/latest_handshake_unix","state#/fields/interfaces/field_type/json_schema/$defs/WireGuardPeer/properties/latest_handshake_unix"]},
"group#b7282383d865f157e2c02d95893c82cc31c5cb4fd78e0906b3f7fb85f2e4fdc6":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"b7282383d865f157e2c02d95893c82cc31c5cb4fd78e0906b3f7fb85f2e4fdc6","unstructured":"no","targets":["method_result:create_interface#/methods/create_interface/returns/$defs/WireGuardPeer/properties/persistent_keepalive","method_result:get_status#/methods/get_status/returns/$defs/WireGuardPeer/properties/persistent_keepalive","state#/fields/interfaces/field_type/json_schema/$defs/WireGuardPeer/properties/persistent_keepalive"]},
"group#e268ce54ae1751d2301ae1da6b6a72fb7dd5ac8ea8086542d828507197c3ef92":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_4725","chunk_sha256":"560cb327b342944f52fb65e4b17c125c9892d6d1e24562da89fe20054b50ece4","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"e268ce54ae1751d2301ae1da6b6a72fb7dd5ac8ea8086542d828507197c3ef92","unstructured":"yes","targets":["method_result:create_interface#/methods/create_interface/returns/$defs/WireGuardPeer/properties/public_key","method_result:get_status#/methods/get_status/returns/$defs/WireGuardPeer/properties/public_key","state#/fields/interfaces/field_type/json_schema/$defs/WireGuardPeer/properties/public_key"]},
"group#e5abdf0bd1063d3d71637bb539bafa7d7253b8de24282714ef14b7ac095d16c0":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"e5abdf0bd1063d3d71637bb539bafa7d7253b8de24282714ef14b7ac095d16c0","unstructured":"no","targets":["method_result:create_interface#/methods/create_interface/returns/$defs/WireGuardPeer/properties/rx_bytes","method_result:get_status#/methods/get_status/returns/$defs/WireGuardPeer/properties/rx_bytes","state#/fields/interfaces/field_type/json_schema/$defs/WireGuardPeer/properties/rx_bytes"]},
"group#c01c4a73823d4b159163e3da20b2e538e4905f177d2926ed590231c63816c8f4":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"c01c4a73823d4b159163e3da20b2e538e4905f177d2926ed590231c63816c8f4","unstructured":"no","targets":["method_result:create_interface#/methods/create_interface/returns/$defs/WireGuardPeer/properties/tx_bytes","method_result:get_status#/methods/get_status/returns/$defs/WireGuardPeer/properties/tx_bytes","state#/fields/interfaces/field_type/json_schema/$defs/WireGuardPeer/properties/tx_bytes"]},
"group#71510b7e1909a8989ae67cd77ffec0bea05ae8ceac810fde77a3ae4b25b5ab2d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"71510b7e1909a8989ae67cd77ffec0bea05ae8ceac810fde77a3ae4b25b5ab2d","unstructured":"yes","targets":["state#/fields/interfaces/field_type/json_schema/additionalProperties"]},
"group#29029053f24f571ce72065ac4e9afd49e320e4167df1c75d0ae6890733ce69eb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"29029053f24f571ce72065ac4e9afd49e320e4167df1c75d0ae6890733ce69eb","unstructured":"yes","targets":["state#/fields/service_persona"]},
"group#46de2dbb533d7f30ecb5204d4c2a4e82df3903701108dad3253b760bd483f231":{"direct_pii":"yes","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"46de2dbb533d7f30ecb5204d4c2a4e82df3903701108dad3253b760bd483f231","unstructured":"yes","targets":["state#/fields/service_persona/field_type/object/email"]},
"group#c5951178d3b089324761e948eb8f94e4d71252e3281e0258dfa077fa34bcce0d":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"c5951178d3b089324761e948eb8f94e4d71252e3281e0258dfa077fa34bcce0d","unstructured":"yes","targets":["state#/fields/service_persona/field_type/object/persona_id"]},
"group#ab03fc0ad6a4fc9a5f0c3a6e1edd3a5efa42cd62aff7c64dad0c0510b92d5f20":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"ab03fc0ad6a4fc9a5f0c3a6e1edd3a5efa42cd62aff7c64dad0c0510b92d5f20","unstructured":"yes","targets":["state#/fields/service_persona/field_type/object/plugin_ref"]},
"group#82f4c171e6e8d740a8ef76ca5f655f18c2a27a5dfa179c4550b9c9787fa078dd":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"82f4c171e6e8d740a8ef76ca5f655f18c2a27a5dfa179c4550b9c9787fa078dd","unstructured":"yes","targets":["state#/fields/service_persona/field_type/object/principal_id"]},
"group#911fcb3a369fe3454b229be3f51841cbe02de255b053605309f1b7e060a3409a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"911fcb3a369fe3454b229be3f51841cbe02de255b053605309f1b7e060a3409a","unstructured":"yes","targets":["method_input:create_interface#/methods/create_interface/args"]},
"group#1b8e3497c639e82db82197b769cab732f1e5cdd7b0cc52649aa5f74c234134fa":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1b8e3497c639e82db82197b769cab732f1e5cdd7b0cc52649aa5f74c234134fa","unstructured":"unresolved","targets":["method_input:create_interface#/methods/create_interface/args/$defs/WireGuardDeviceConfig"]},
"group#b77db77873f83d4d3aa375c3958e7080a230c3554ec8de0b65695d5132d53681":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b77db77873f83d4d3aa375c3958e7080a230c3554ec8de0b65695d5132d53681","unstructured":"no","targets":["method_input:create_interface#/methods/create_interface/args/$defs/WireGuardDeviceConfig/additionalProperties"]},
"group#39cb52cc4f5ae4ea506aeb496dd20e1fc1f1c82eca2a01a0c1834d5e849715eb":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"39cb52cc4f5ae4ea506aeb496dd20e1fc1f1c82eca2a01a0c1834d5e849715eb","unstructured":"no","targets":["method_input:create_interface#/methods/create_interface/args/$defs/WireGuardDeviceConfig/properties/fwmark"]},
"group#3a9ffc97d14966a255f3c6a8dcc2637be07f8f8eee1e8851f89507c8adaef2e2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"3a9ffc97d14966a255f3c6a8dcc2637be07f8f8eee1e8851f89507c8adaef2e2","unstructured":"no","targets":["method_input:create_interface#/methods/create_interface/args/$defs/WireGuardDeviceConfig/properties/listen_port"]},
"group#feb0368d866e2c98aeea39ffdcbe8dce1782c7a005b4cb9d729589966bd8a1fe":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"feb0368d866e2c98aeea39ffdcbe8dce1782c7a005b4cb9d729589966bd8a1fe","unstructured":"yes","targets":["method_input:create_interface#/methods/create_interface/args/$defs/WireGuardDeviceConfig/properties/peers"]},
"group#6907aa4e47e0dd05f131b52146e5032b4bc7eddd66edcff5c39057df19fb7f1e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6907aa4e47e0dd05f131b52146e5032b4bc7eddd66edcff5c39057df19fb7f1e","unstructured":"unresolved","targets":["method_input:create_interface#/methods/create_interface/args/$defs/WireGuardDeviceConfig/properties/peers/items"]},
"group#6d71fa0cd6b41ef9f16dff58828c09dee97a3e2aec56ddd2e68b19544507ce2f":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_1181","chunk_sha256":"a504453ab74840ea47ea295c54d8b65c30fa89c3e36ba60ffb8bc39fd2ce6927","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"yes","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"yes","semantic_role":"credential","source_fingerprint":"6d71fa0cd6b41ef9f16dff58828c09dee97a3e2aec56ddd2e68b19544507ce2f","unstructured":"yes","targets":["method_input:create_interface#/methods/create_interface/args/$defs/WireGuardDeviceConfig/properties/private_key"]},
"group#b2f7dc3a9664668ae6613fb9fef8c326d593a56bf6a647f5dc16acd6ae331410":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b2f7dc3a9664668ae6613fb9fef8c326d593a56bf6a647f5dc16acd6ae331410","unstructured":"unresolved","targets":["method_input:create_interface#/methods/create_interface/args/$defs/WireGuardPeerConfig"]},
"group#7105cc83d87c1394169937c949ed0c8638013212611afe449759dc4161020b46":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7105cc83d87c1394169937c949ed0c8638013212611afe449759dc4161020b46","unstructured":"no","targets":["method_input:create_interface#/methods/create_interface/args/$defs/WireGuardPeerConfig/additionalProperties"]},
"group#380198efcb8c224322747c911c2721081fc63ceaf926c1c134bfccd4fb09899c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"380198efcb8c224322747c911c2721081fc63ceaf926c1c134bfccd4fb09899c","unstructured":"yes","targets":["method_input:create_interface#/methods/create_interface/args/$defs/WireGuardPeerConfig/properties/allowed_ips"]},
"group#7e12a43ed0bba56e7cb71579e56d87d2206d0ef2e3dc7c2eb41d574d78419583":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7e12a43ed0bba56e7cb71579e56d87d2206d0ef2e3dc7c2eb41d574d78419583","unstructured":"yes","targets":["method_input:create_interface#/methods/create_interface/args/$defs/WireGuardPeerConfig/properties/allowed_ips/items"]},
"group#2c3277774ec2154ff346916a6c8a358efcb9d90a568bf58750d9e98f06044371":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_1179","chunk_sha256":"cce6d6d9d362dc29230a480cd7e76105ebadb8aec1ddfe59eef80ea41d5cff35","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"2c3277774ec2154ff346916a6c8a358efcb9d90a568bf58750d9e98f06044371","unstructured":"yes","targets":["method_input:create_interface#/methods/create_interface/args/$defs/WireGuardPeerConfig/properties/endpoint"]},
"group#46606b1ccd95cecd9e3128f672c9e4552eebe5b9cbc0641719f7eb0800be1181":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"46606b1ccd95cecd9e3128f672c9e4552eebe5b9cbc0641719f7eb0800be1181","unstructured":"no","targets":["method_input:create_interface#/methods/create_interface/args/$defs/WireGuardPeerConfig/properties/persistent_keepalive"]},
"group#8050faca320344fb7760b5b2fb9f2f0cac808956d0b3aaf305b70a8c643cd3dd":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"yes","semantic_role":"credential","source_fingerprint":"8050faca320344fb7760b5b2fb9f2f0cac808956d0b3aaf305b70a8c643cd3dd","unstructured":"yes","targets":["method_input:create_interface#/methods/create_interface/args/$defs/WireGuardPeerConfig/properties/preshared_key"]},
"group#dedcbd88b4c83d4e3097bbabcbdf05a10e454c5aded88a54ba34ea239c17d817":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_4725","chunk_sha256":"560cb327b342944f52fb65e4b17c125c9892d6d1e24562da89fe20054b50ece4","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"credential","source_fingerprint":"dedcbd88b4c83d4e3097bbabcbdf05a10e454c5aded88a54ba34ea239c17d817","unstructured":"yes","targets":["method_input:create_interface#/methods/create_interface/args/$defs/WireGuardPeerConfig/properties/public_key"]},
"group#469846d5d5e50cc02bef1ce6d07c9f032fd5b487be84a56194f723cd0188f904":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"469846d5d5e50cc02bef1ce6d07c9f032fd5b487be84a56194f723cd0188f904","unstructured":"no","targets":["method_input:create_interface#/methods/create_interface/args/additionalProperties"]},
"group#07e7c33750fb0c9eacbf3941039a167f53974696275047775c3b676017f5bb10":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"07e7c33750fb0c9eacbf3941039a167f53974696275047775c3b676017f5bb10","unstructured":"yes","targets":["method_input:create_interface#/methods/create_interface/args/properties/addresses"]},
"group#333db8395bc895ab71d9955c6baa344a80b64498ffcbe0925b72235f05e1d4c1":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"333db8395bc895ab71d9955c6baa344a80b64498ffcbe0925b72235f05e1d4c1","unstructured":"yes","targets":["method_input:create_interface#/methods/create_interface/args/properties/addresses/items"]},
"group#bbda0310da768f9362f9a09dea3df1997985a7d19868d38e75b69962f8cf0bc1":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"bbda0310da768f9362f9a09dea3df1997985a7d19868d38e75b69962f8cf0bc1","unstructured":"unresolved","targets":["method_input:create_interface#/methods/create_interface/args/properties/device"]},
"group#5af5c178f94122bdcca9555753f692053dbac04809ce6035f6af06ff4ff89981":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5af5c178f94122bdcca9555753f692053dbac04809ce6035f6af06ff4ff89981","unstructured":"yes","targets":["method_input:create_interface#/methods/create_interface/args/properties/interface_name"]},
"group#ce2270cb0e2db558331abf55690367b87c3df802a606145d3af293ec2d681909":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"ce2270cb0e2db558331abf55690367b87c3df802a606145d3af293ec2d681909","unstructured":"no","targets":["method_input:create_interface#/methods/create_interface/args/properties/mtu"]},
"group#4646e6ad32c99a702433b47b471d7728254bf11da7fec1f1292460bcab2902fb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4646e6ad32c99a702433b47b471d7728254bf11da7fec1f1292460bcab2902fb","unstructured":"yes","targets":["method_result:create_interface#/methods/create_interface/returns"]},
"group#b00fb112cb5f598b8d3dfc50b071b539bbff63da7f55121b0241110ccc3d956b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"b00fb112cb5f598b8d3dfc50b071b539bbff63da7f55121b0241110ccc3d956b","unstructured":"unresolved","targets":["method_result:create_interface#/methods/create_interface/returns/properties/status"]},
"group#d11fa6810598d5d3c7974833a820e09d70d38f4c06d4e84fd69fa96546dfe9c8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d11fa6810598d5d3c7974833a820e09d70d38f4c06d4e84fd69fa96546dfe9c8","unstructured":"yes","targets":["method_input:get_status#/methods/get_status/args"]},
"group#4b64d27bbacd25f1e1a0bd52a160437245b92c82eda031e169265d39a96b14fb":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4b64d27bbacd25f1e1a0bd52a160437245b92c82eda031e169265d39a96b14fb","unstructured":"no","targets":["method_input:get_status#/methods/get_status/args/additionalProperties"]},
"group#e9eea1f9777882654177dc35a037234d586a6127504376b8b0343543fbf4478a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e9eea1f9777882654177dc35a037234d586a6127504376b8b0343543fbf4478a","unstructured":"yes","targets":["method_input:get_status#/methods/get_status/args/properties/interface_name"]},
"group#ba0bc4029fb0a602df883f4549570734f0c9ae7e11853f8856d0acd027399322":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ba0bc4029fb0a602df883f4549570734f0c9ae7e11853f8856d0acd027399322","unstructured":"unresolved","targets":["method_result:get_status#/methods/get_status/returns"]},
"group#45d9391afcaebf572c85aa526ae52733311f5d412c629143f6ba567097ff9f7c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"45d9391afcaebf572c85aa526ae52733311f5d412c629143f6ba567097ff9f7c","unstructured":"no","targets":["method_result:get_status#/methods/get_status/returns/additionalProperties"]},
"group#fc083e4842e110632555debbf2f0308ad6dffa42214f7cd1a157d8acb118dbd8":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fc083e4842e110632555debbf2f0308ad6dffa42214f7cd1a157d8acb118dbd8","unstructured":"yes","targets":["method_result:get_status#/methods/get_status/returns/properties/addresses"]},
"group#ee50f0c69fb8c63618a48a4af03f53bf506873395feab4182fc22b3c044df187":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ee50f0c69fb8c63618a48a4af03f53bf506873395feab4182fc22b3c044df187","unstructured":"yes","targets":["method_result:get_status#/methods/get_status/returns/properties/addresses/items"]},
"group#27a697611c67e4923f9a5cc28fee69bdaf2bb12cc71add8b1bfd3db13504aafa":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"27a697611c67e4923f9a5cc28fee69bdaf2bb12cc71add8b1bfd3db13504aafa","unstructured":"no","targets":["method_result:get_status#/methods/get_status/returns/properties/admin_up"]},
"group#472e0178d5c7384506753a2e75f632f3dcec61137a0210d0b861adea5847b9ef":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"472e0178d5c7384506753a2e75f632f3dcec61137a0210d0b861adea5847b9ef","unstructured":"unresolved","targets":["method_result:get_status#/methods/get_status/returns/properties/interface"]},
"group#25da347a7e3838ef4bbafdd043e86b0947c3458d786018a4b639a9539229afcc":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"25da347a7e3838ef4bbafdd043e86b0947c3458d786018a4b639a9539229afcc","unstructured":"unresolved","targets":["method_result:get_status#/methods/get_status/returns/properties/interface/anyOf/0"]},
"group#80f277fe9d305055393f11a9b22671e5d3f1cfbe808c45005592d7404e65296f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"80f277fe9d305055393f11a9b22671e5d3f1cfbe808c45005592d7404e65296f","unstructured":"no","targets":["method_result:get_status#/methods/get_status/returns/properties/interface/anyOf/1"]},
"group#2a1d51276d1feb02f3d0804d5aa36d46000cec3d52a5e39419a75e7bd23a7361":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2a1d51276d1feb02f3d0804d5aa36d46000cec3d52a5e39419a75e7bd23a7361","unstructured":"no","targets":["method_result:get_status#/methods/get_status/returns/properties/mtu"]},
"group#5548e2e93345a90a1fd85802306a42d7fce7c4d8416f7047c935674703823b6d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5548e2e93345a90a1fd85802306a42d7fce7c4d8416f7047c935674703823b6d","unstructured":"unresolved","targets":["method_result:get_status#/methods/get_status/returns/properties/service_persona"]}
}"####,
    }
}
// End source-owned Jev field context.
