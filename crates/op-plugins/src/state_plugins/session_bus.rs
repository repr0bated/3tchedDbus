//! The identity-bound session bus, represented as a sealed plugin.
//!
//! The `dbus-daemon` process itself is host infrastructure (one daemon per
//! container, run by runit); this plugin is that bus's governed
//! representation: its schema declares the bus as an object with typed,
//! read-only observations. Lifecycle stays with the host bus owner; this
//! plugin never starts or stops a daemon.

use anyhow::{Result, bail};
use async_trait::async_trait;
use op_state::{ApplyResult, Checkpoint, PluginCapabilities, StateDiff, StatePlugin};
use op_state_store::{CapabilityDecl, PluginSchema, SideEffect};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use simd_json::OwnedValue;

pub fn default_address() -> String {
    "unix:path=/run/opdbus/session-bus.sock".into()
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetBusStateInput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[10,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b9048907b05410a7c711eb44aa52cdf5ef7bf869c7c483838943438d665208a4","st":[57,310,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Session bus address; omission selects the caller's own bus.
    #[serde(default = "default_address")]
    pub address: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListNamesInput {
    #[serde(default = "default_address")]
    pub address: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetNameOwnerInput {
    #[serde(default = "default_address")]
    pub address: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ec674cb6e9e38ad061d3b8ce81c6692688cdeb2ccb4c3c25f4a54f3fc6a414a8","st":[57,490,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Well-known bus name to resolve, e.g. `org.opdbus.v1.plugins`.
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct IntrospectObjectInput {
    #[serde(default = "default_address")]
    pub address: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"infrastructure","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"77d4fa804e231a69fd3bf8299253bca5fd256574d06af39948d6ad723e4b8853","st":[57,630,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Destination bus name that owns the object.
    pub destination: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[20,980],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"2770bf3a5cb8a221baab83f6e8c2d5ec192d5210b52a7f2977cfa26c55d69d79","st":[57,790,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Absolute object path, e.g. `/org/opdbus/v1/plugins/identity_sled`.
    pub object_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NameOwnerOutput {
    pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[20,980],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6c0ba68b230887350bda8e7795962dd4328d025c7d7ed93550e8cfdef9f94d6f","st":[24,450,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Unique connection name of the owner, empty when the name is unowned.
    pub owner: String,
    pub owned: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListNamesOutput {
    pub address: String,
    pub names: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct IntrospectObjectOutput {
    pub destination: String,
    pub object_path: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"code_schema","ip":[110,900],"pii":[180,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"244d3c7383a69c56a9e2ed81cc5d3cb709451e17549dc1f22d43271382c136cf","st":[15,650,3],"unstructured":"yes","semantic_type_hint":"document_content"} */ /// Introspection XML exactly as the destination returned it.
    pub xml: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.software.plugin.session-bus.schema@v1"))]
#[schemars(extend("x-oscal-category" = "service"))]
pub struct SessionBusState {
    #[schemars(extend("readOnly" = true))]
    pub address: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"1b87d6bdc017b06d6d222fbc4478422f5ed019965447d285cd4467edbd3bc8dc","st":[57,580,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Kernel-assigned bus identifier (`org.freedesktop.DBus` `BusID`).
    #[schemars(extend("readOnly" = true))]
    pub bus_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"1659aacefa55e42e3ea9aa5a4780fb2f20de48616353214f3b58ac69644aa7d7","st":[64,990,3],"unstructured":"unresolved","semantic_type_hint":"status"} */ /// listening or absent; reported by the host bus owner.
    #[schemars(extend("readOnly" = true))]
    pub phase: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3e13bd9e7bc0116c1510fd60c1b30849ac7d98f494edd66e3774d3bfa0168ca0","st":[28,450,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Incus instance native name this bus serves; empty on the shared bus.
    #[schemars(extend("readOnly" = true))]
    pub container: String,
    #[schemars(extend("readOnly" = true))]
    pub owned_names: Vec<String>,
}

pub fn session_bus_schema_derived() -> PluginSchema {
    use super::plugin_scaffold_helpers::method_decl_from_schemars_with_output as method;
    let root =
        serde_json::to_value(schemars::schema_for!(SessionBusState)).expect("session bus schema");
    let mut schema = super::schemars_adapter::plugin_schema_from_json(
        "session_bus",
        "2.0.0",
        "Governed representation of the identity-bound session bus: owned names, object introspection and bus state",
        &root,
    );
    for (name, decl) in [
        (
            "get_state",
            method::<GetBusStateInput, SessionBusState>(
                "get_state",
                SideEffect::Read,
                true,
                "session_bus.read",
                "obs.service.session-bus.state@v1",
            ),
        ),
        (
            "list_names",
            method::<ListNamesInput, ListNamesOutput>(
                "list_names",
                SideEffect::Read,
                true,
                "session_bus.read",
                "obs.service.session-bus.names@v1",
            ),
        ),
        (
            "get_name_owner",
            method::<GetNameOwnerInput, NameOwnerOutput>(
                "get_name_owner",
                SideEffect::Read,
                true,
                "session_bus.read",
                "obs.service.session-bus.name-owner@v1",
            ),
        ),
        (
            "introspect_object",
            method::<IntrospectObjectInput, IntrospectObjectOutput>(
                "introspect_object",
                SideEffect::Read,
                true,
                "session_bus.read",
                "obs.service.session-bus.introspect@v1",
            ),
        ),
    ] {
        schema.methods.insert(name.into(), decl);
    }
    schema.capabilities.insert(
        "session_bus.read".into(),
        CapabilityDecl {
            id: "session_bus.read".into(),
            description: "Grants: get_state, list_names, get_name_owner, introspect_object."
                .into(),
        },
    );
    super::common::oscal::ensure_category_metadata_fields(&mut schema);
    schema
}

#[derive(Default)]
pub struct SessionBusPlugin;
impl SessionBusPlugin {
    pub fn new() -> Self {
        Self
    }
}
#[async_trait]
impl StatePlugin for SessionBusPlugin {
    fn name(&self) -> &str {
        "session_bus"
    }
    fn version(&self) -> &str {
        "2.0.0"
    }
    fn schema(&self) -> Option<PluginSchema> {
        Some(session_bus_schema_derived().subsidiary(|_| false))
    }
    async fn calculate_diff(&self, _: &OwnedValue, _: &OwnedValue) -> Result<StateDiff> {
        bail!("session bus lifecycle is controlled by the host bus owner")
    }
    async fn apply_state(&self, _: &StateDiff) -> Result<ApplyResult> {
        bail!("session bus state cannot be applied outside its host owner")
    }
    async fn verify_state(&self, _: &OwnedValue) -> Result<bool> {
        bail!("session bus verification requires the host bus owner")
    }
    async fn create_checkpoint(&self) -> Result<Checkpoint> {
        bail!("live bus connections cannot be checkpointed")
    }
    async fn rollback(&self, _: &Checkpoint) -> Result<()> {
        bail!("live bus connections cannot be rolled back")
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
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn schema_is_typed_with_named_methods() {
        let schema = session_bus_schema_derived();
        assert_eq!(schema.version, "2.0.0");
        assert_eq!(schema.methods.len(), 4);
        assert!(
            schema
                .methods
                .values()
                .all(|method| method.returns.is_some())
        );
        assert!(
            serde_json::from_value::<GetNameOwnerInput>(
                serde_json::json!({"name":"org.opdbus.v1.plugins","ignored":1})
            )
            .is_err()
        );
        assert!(
            serde_json::from_value::<GetNameOwnerInput>(
                serde_json::json!({"name":"org.opdbus.v1.plugins"})
            )
            .is_ok()
        );
    }
}
inventory::submit! {
    crate::default_registry::PluginReg::new("session_bus", |_ctx| std::sync::Arc::new(SessionBusPlugin::new()))
}

// Source-owned Jev field context. Candidate classifications require review.
inventory::submit! {
    op_blob::field_context::PluginFieldContexts {
        plugin_id: "session_bus",
        contract_sha256: "1a1fb30a0ec4d55ae031ed997a34393665e7fad032d7a11808f56cfcda3855ab",
        annotations_json: r####"{
"group#b9048907b05410a7c711eb44aa52cdf5ef7bf869c7c483838943438d665208a4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[10,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b9048907b05410a7c711eb44aa52cdf5ef7bf869c7c483838943438d665208a4","st":[57,310,3],"unstructured":"yes","targets":["method_input:get_state#/methods/get_state/args/properties/address"]},
"group#ec674cb6e9e38ad061d3b8ce81c6692688cdeb2ccb4c3c25f4a54f3fc6a414a8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ec674cb6e9e38ad061d3b8ce81c6692688cdeb2ccb4c3c25f4a54f3fc6a414a8","st":[57,490,3],"unstructured":"yes","targets":["method_input:get_name_owner#/methods/get_name_owner/args/properties/name"]},
"group#77d4fa804e231a69fd3bf8299253bca5fd256574d06af39948d6ad723e4b8853":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"infrastructure","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"77d4fa804e231a69fd3bf8299253bca5fd256574d06af39948d6ad723e4b8853","st":[57,630,3],"unstructured":"yes","targets":["method_input:introspect_object#/methods/introspect_object/args/properties/destination"]},
"group#2770bf3a5cb8a221baab83f6e8c2d5ec192d5210b52a7f2977cfa26c55d69d79":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[20,980],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"2770bf3a5cb8a221baab83f6e8c2d5ec192d5210b52a7f2977cfa26c55d69d79","st":[57,790,3],"unstructured":"yes","targets":["method_input:introspect_object#/methods/introspect_object/args/properties/object_path"]},
"group#6c0ba68b230887350bda8e7795962dd4328d025c7d7ed93550e8cfdef9f94d6f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[20,980],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6c0ba68b230887350bda8e7795962dd4328d025c7d7ed93550e8cfdef9f94d6f","st":[24,450,3],"unstructured":"yes","targets":["method_result:get_name_owner#/methods/get_name_owner/returns/properties/owner"]},
"group#244d3c7383a69c56a9e2ed81cc5d3cb709451e17549dc1f22d43271382c136cf":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"code_schema","ip":[110,900],"pii":[180,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"244d3c7383a69c56a9e2ed81cc5d3cb709451e17549dc1f22d43271382c136cf","st":[15,650,3],"unstructured":"yes","targets":["method_result:introspect_object#/methods/introspect_object/returns/properties/xml"]},
"group#1b87d6bdc017b06d6d222fbc4478422f5ed019965447d285cd4467edbd3bc8dc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"1b87d6bdc017b06d6d222fbc4478422f5ed019965447d285cd4467edbd3bc8dc","st":[57,580,3],"unstructured":"yes","targets":["method_result:get_state#/methods/get_state/returns/properties/bus_id","state#/fields/bus_id"]},
"group#1659aacefa55e42e3ea9aa5a4780fb2f20de48616353214f3b58ac69644aa7d7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"1659aacefa55e42e3ea9aa5a4780fb2f20de48616353214f3b58ac69644aa7d7","st":[64,990,3],"unstructured":"unresolved","targets":["method_result:get_state#/methods/get_state/returns/properties/phase","state#/fields/phase"]},
"group#3e13bd9e7bc0116c1510fd60c1b30849ac7d98f494edd66e3774d3bfa0168ca0":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3e13bd9e7bc0116c1510fd60c1b30849ac7d98f494edd66e3774d3bfa0168ca0","st":[28,450,3],"unstructured":"yes","targets":["method_result:get_state#/methods/get_state/returns/properties/container","state#/fields/container"]},
"group#b246347aba08d70225c15d05e8e011555f62475c32e89e4bf33112039a201553":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"identity_access","ip":[10,990],"pii":[170,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b246347aba08d70225c15d05e8e011555f62475c32e89e4bf33112039a201553","st":[70,710,3],"unstructured":"yes","targets":["state#/fields/address"]},
"group#020ae5071ea856c74845ef8ef8509fb3d88475132ce8846c17f86eb4ba7dd950":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"identity_access","ip":[20,980],"pii":[360,630]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"020ae5071ea856c74845ef8ef8509fb3d88475132ce8846c17f86eb4ba7dd950","st":[3,1000,3],"unstructured":"yes","targets":["state#/fields/owned_names"]},
"group#b6c34f096657614038a51b53fb2699bf10cd31cd2e72ea518f0cf7befe81aed7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"identity_access","ip":[30,970],"pii":[320,680]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b6c34f096657614038a51b53fb2699bf10cd31cd2e72ea518f0cf7befe81aed7","st":[66,420,3],"unstructured":"yes","targets":["state#/fields/owned_names/field_type/array"]},
"group#6c0aec837943b1dfa072ee34bb0cbc3b76ce129583973fa88d16f22f12d4e821":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"code_schema","ip":[30,970],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6c0aec837943b1dfa072ee34bb0cbc3b76ce129583973fa88d16f22f12d4e821","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:get_name_owner#/methods/get_name_owner/args"]},
"group#5f0573fa3b283b86ae4c9dfbb3cfa181390558e5c243508b21a1c4f63f0de762":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"code_schema","ip":[30,970],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5f0573fa3b283b86ae4c9dfbb3cfa181390558e5c243508b21a1c4f63f0de762","st":[58,1000,2],"unstructured":"no","targets":["method_input:get_name_owner#/methods/get_name_owner/args/additionalProperties"]},
"group#f3bd44159fabeb78cb22a8ba80a9359b588370306c80c0239c9eaa1845e275b5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"identity_access","ip":[20,980],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f3bd44159fabeb78cb22a8ba80a9359b588370306c80c0239c9eaa1845e275b5","st":[70,700,3],"unstructured":"yes","targets":["method_input:get_name_owner#/methods/get_name_owner/args/properties/address"]},
"group#13424477648ed410804896713439233278021bfe5ffb1abe88076155d3738a98":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"code_schema","ip":[30,970],"pii":[250,750]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"13424477648ed410804896713439233278021bfe5ffb1abe88076155d3738a98","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:get_name_owner#/methods/get_name_owner/returns"]},
"group#c1d0f8b08b74d59d195a21bbc0731578fc03d786dbe865f71424bcfd3745287b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"structural_metadata","ip":[20,980],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c1d0f8b08b74d59d195a21bbc0731578fc03d786dbe865f71424bcfd3745287b","st":[58,1000,2],"unstructured":"no","targets":["method_result:get_name_owner#/methods/get_name_owner/returns/additionalProperties"]},
"group#1104f8ebbf0d05982a4c606eb5830d3473e89798804e2dd34d464b6506f5980e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"infrastructure","ip":[30,980],"pii":[230,770]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1104f8ebbf0d05982a4c606eb5830d3473e89798804e2dd34d464b6506f5980e","st":[66,380,3],"unstructured":"yes","targets":["method_result:get_name_owner#/methods/get_name_owner/returns/properties/name"]},
"group#6ec7e846235b96000092bde49069b948eadca5bee9dfd718237a51de4811894c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"identity_access","ip":[10,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6ec7e846235b96000092bde49069b948eadca5bee9dfd718237a51de4811894c","st":[1,1000,3],"unstructured":"no","targets":["method_result:get_name_owner#/methods/get_name_owner/returns/properties/owned"]},
"group#b9d808ab6ad591893d867f66da8d9f65fba11ded7c9ef3eb44d2c59d35154c08":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"structural_metadata","ip":[30,970],"pii":[190,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b9d808ab6ad591893d867f66da8d9f65fba11ded7c9ef3eb44d2c59d35154c08","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:get_state#/methods/get_state/args"]},
"group#04e04996eb19546167c1e5bec230de5d492470488225faca8d3d7032ba6724fe":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"code_schema","ip":[30,970],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"04e04996eb19546167c1e5bec230de5d492470488225faca8d3d7032ba6724fe","st":[58,1000,2],"unstructured":"no","targets":["method_input:get_state#/methods/get_state/args/additionalProperties"]},
"group#0b66c49b423200182551d26fec11bddbd9333ca69b031f185aaee10ea1bc1fae":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"infrastructure","ip":[20,980],"pii":[170,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0b66c49b423200182551d26fec11bddbd9333ca69b031f185aaee10ea1bc1fae","st":[65,1000,2],"unstructured":"yes","targets":["method_result:get_state#/methods/get_state/returns"]},
"group#3423f627d58ef8ebda7cdcf5f99e3185f2d2cb895e25fb35137618068b6c47ae":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"infrastructure","ip":[10,990],"pii":[100,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3423f627d58ef8ebda7cdcf5f99e3185f2d2cb895e25fb35137618068b6c47ae","st":[70,710,3],"unstructured":"yes","targets":["method_result:get_state#/methods/get_state/returns/properties/address"]},
"group#a0cc145e8b1ad8437136dc25df8d776e0c7886cc152ff02aeda89c358335403b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"infrastructure","ip":[20,980],"pii":[260,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a0cc145e8b1ad8437136dc25df8d776e0c7886cc152ff02aeda89c358335403b","st":[3,1000,3],"unstructured":"yes","targets":["method_result:get_state#/methods/get_state/returns/properties/owned_names"]},
"group#5da07a2ec4bfe7dd9a2e9c34bf55a8b03fddecf521bf6441da15a40c9eea7100":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"infrastructure","ip":[20,980],"pii":[300,720]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5da07a2ec4bfe7dd9a2e9c34bf55a8b03fddecf521bf6441da15a40c9eea7100","st":[66,670,3],"unstructured":"yes","targets":["method_result:get_state#/methods/get_state/returns/properties/owned_names/items"]},
"group#f8d32efc604b88c445a9f863d1928a96a5167c9445e90713e528fd841d92a234":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"code_schema","ip":[40,960],"pii":[260,750]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f8d32efc604b88c445a9f863d1928a96a5167c9445e90713e528fd841d92a234","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:introspect_object#/methods/introspect_object/args"]},
"group#46dcdb5b8f5e5680b8d4bad4982e1cd50752d5ced0c2cd4014298958df9975af":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"code_schema","ip":[20,980],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"46dcdb5b8f5e5680b8d4bad4982e1cd50752d5ced0c2cd4014298958df9975af","st":[58,1000,2],"unstructured":"no","targets":["method_input:introspect_object#/methods/introspect_object/args/additionalProperties"]},
"group#cd273df1969b7b924eb425e1201a1ed57c7352f81b4c96991197270ef06f8e3d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"infrastructure","ip":[20,980],"pii":[240,770]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cd273df1969b7b924eb425e1201a1ed57c7352f81b4c96991197270ef06f8e3d","st":[70,620,3],"unstructured":"yes","targets":["method_input:introspect_object#/methods/introspect_object/args/properties/address"]},
"group#847f1ff7940c8519294b1e8f81be95bbc3dd22521fc04ac6be41a3e93d1b2954":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"code_schema","ip":[60,950],"pii":[220,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"847f1ff7940c8519294b1e8f81be95bbc3dd22521fc04ac6be41a3e93d1b2954","st":[65,1000,2],"unstructured":"yes","targets":["method_result:introspect_object#/methods/introspect_object/returns"]},
"group#b4a520deecfa4c9e17cf7e155cc3d4b2404cbf67ab93d6fc766e9934f8af86c9":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"code_schema","ip":[30,970],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b4a520deecfa4c9e17cf7e155cc3d4b2404cbf67ab93d6fc766e9934f8af86c9","st":[58,1000,2],"unstructured":"no","targets":["method_result:introspect_object#/methods/introspect_object/returns/additionalProperties"]},
"group#54502f22e6e812b0aedd7f8ac49ba94f1bb343840148313cd26152a603c62cef":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"infrastructure","ip":[20,980],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"54502f22e6e812b0aedd7f8ac49ba94f1bb343840148313cd26152a603c62cef","st":[70,460,3],"unstructured":"yes","targets":["method_result:introspect_object#/methods/introspect_object/returns/properties/destination"]},
"group#1b9e241683b68a45dd166067841f0435b7d7ece2ff36663939428e18c5fd261d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"infrastructure","ip":[30,980],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1b9e241683b68a45dd166067841f0435b7d7ece2ff36663939428e18c5fd261d","st":[57,360,3],"unstructured":"yes","targets":["method_result:introspect_object#/methods/introspect_object/returns/properties/object_path"]},
"group#7042c221fd1939fe57eeb1a7173ba17dcb4d4e253332df9c47e43c0ad0c58502":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"code_schema","ip":[40,970],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7042c221fd1939fe57eeb1a7173ba17dcb4d4e253332df9c47e43c0ad0c58502","st":[65,1000,2],"unstructured":"yes","targets":["method_input:list_names#/methods/list_names/args"]},
"group#fc26ce56a58401e68f4a41fcbf02b8cfa6225576bd62f58a1170bf9ed70afd84":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"code_schema","ip":[20,980],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"fc26ce56a58401e68f4a41fcbf02b8cfa6225576bd62f58a1170bf9ed70afd84","st":[58,1000,2],"unstructured":"no","targets":["method_input:list_names#/methods/list_names/args/additionalProperties"]},
"group#9c753d91ca61c6df7d734f018f773c5b93458dd4959bca19543faf42c76dd0df":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"infrastructure","ip":[20,980],"pii":[200,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9c753d91ca61c6df7d734f018f773c5b93458dd4959bca19543faf42c76dd0df","st":[70,690,3],"unstructured":"yes","targets":["method_input:list_names#/methods/list_names/args/properties/address"]},
"group#f39804438de64feba5c0ba64934618579e40a0786360ae492514e1e772c1e77f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"infrastructure","ip":[30,970],"pii":[300,700]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f39804438de64feba5c0ba64934618579e40a0786360ae492514e1e772c1e77f","st":[65,1000,2],"unstructured":"yes","targets":["method_result:list_names#/methods/list_names/returns"]},
"group#d27cfab025baa0bb5ccea4192791c59087a4463fcc4d405a3c0a37f92d3ce8d1":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[20,980],"pii":[90,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d27cfab025baa0bb5ccea4192791c59087a4463fcc4d405a3c0a37f92d3ce8d1","st":[58,1000,2],"unstructured":"no","targets":["method_result:list_names#/methods/list_names/returns/additionalProperties"]},
"group#e68630079d1f3ce0bb3334a8f5643c69660936a104c5196ed80d1a9476af458b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[10,990],"pii":[190,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e68630079d1f3ce0bb3334a8f5643c69660936a104c5196ed80d1a9476af458b","st":[70,740,3],"unstructured":"yes","targets":["method_result:list_names#/methods/list_names/returns/properties/address"]},
"group#c13dceee72365f126e5ad7ffe9472bc8e8b43deb6f45f4ebb7df4c37ce85a93c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[30,980],"pii":[370,650]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c13dceee72365f126e5ad7ffe9472bc8e8b43deb6f45f4ebb7df4c37ce85a93c","st":[3,990,3],"unstructured":"yes","targets":["method_result:list_names#/methods/list_names/returns/properties/names"]},
"group#c5d8cd41e34a2d2594ecb631bf344154572889185b10dd3b8666aedd68212f9e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"infrastructure","ip":[40,960],"pii":[160,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c5d8cd41e34a2d2594ecb631bf344154572889185b10dd3b8666aedd68212f9e","st":[66,440,3],"unstructured":"yes","targets":["method_result:list_names#/methods/list_names/returns/properties/names/items"]}
}"####,
    }
}
// End source-owned Jev field context.
