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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b362e552109fd7119627d5d03eaa4a16d09cc00c6d47663c5cd8b6497745021b","unstructured":"yes"} */ /// Session bus address; omission selects the caller's own bus.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f06d4686636250e1397194c3d0c707b6d4e13b16fb57de4556a5da4e0463fec1","unstructured":"yes"} */ /// Well-known bus name to resolve, e.g. `org.opdbus.v1.plugins`.
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct IntrospectObjectInput {
    #[serde(default = "default_address")]
    pub address: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2a1cccc866a838234cf191af4dbd686b92d7ba111a2d4f4060394510b83ecb4f","unstructured":"yes"} */ /// Destination bus name that owns the object.
    pub destination: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"05e713a20b8f2e0be06227712e1a1c1f00887fc673cb553eedcfa1ca84beed90","unstructured":"yes"} */ /// Absolute object path, e.g. `/org/opdbus/v1/plugins/identity_sled`.
    pub object_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NameOwnerOutput {
    pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2bc7e33ef5a2970dbd6e4894d744c7156db5b9e565315cae4e06c930ccc40880","unstructured":"yes"} */ /// Unique connection name of the owner, empty when the name is unowned.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"c618af9e60629805f621b3e135c84059509b9071adaf941281391c365a2b96d2","unstructured":"yes"} */ /// Introspection XML exactly as the destination returned it.
    pub xml: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.software.plugin.session-bus.schema@v1"))]
#[schemars(extend("x-oscal-category" = "service"))]
pub struct SessionBusState {
    #[schemars(extend("readOnly" = true))]
    pub address: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"b17f89725e7cf94e1a69eac68ae8d4ce1dc605dd82011dc25ceec8201670039e","unstructured":"yes"} */ /// Kernel-assigned bus identifier (`org.freedesktop.DBus` `BusID`).
    #[schemars(extend("readOnly" = true))]
    pub bus_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"33f9e93a0fee50ff0c906ce62dd095c42a2ba59246a2a1129043625cb357d58c","unstructured":"unresolved"} */ /// listening or absent; reported by the host bus owner.
    #[schemars(extend("readOnly" = true))]
    pub phase: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f7784fbd7f4e0d0c97e88e7b9e2391e2340b780159de89e9b46413e12526893b","unstructured":"yes"} */ /// Incus instance native name this bus serves; empty on the shared bus.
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
"group#b362e552109fd7119627d5d03eaa4a16d09cc00c6d47663c5cd8b6497745021b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b362e552109fd7119627d5d03eaa4a16d09cc00c6d47663c5cd8b6497745021b","unstructured":"yes","targets":["method_input:get_state#/methods/get_state/args/properties/address"]},
"group#f06d4686636250e1397194c3d0c707b6d4e13b16fb57de4556a5da4e0463fec1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f06d4686636250e1397194c3d0c707b6d4e13b16fb57de4556a5da4e0463fec1","unstructured":"yes","targets":["method_input:get_name_owner#/methods/get_name_owner/args/properties/name"]},
"group#2a1cccc866a838234cf191af4dbd686b92d7ba111a2d4f4060394510b83ecb4f":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2a1cccc866a838234cf191af4dbd686b92d7ba111a2d4f4060394510b83ecb4f","unstructured":"yes","targets":["method_input:introspect_object#/methods/introspect_object/args/properties/destination"]},
"group#05e713a20b8f2e0be06227712e1a1c1f00887fc673cb553eedcfa1ca84beed90":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"05e713a20b8f2e0be06227712e1a1c1f00887fc673cb553eedcfa1ca84beed90","unstructured":"yes","targets":["method_input:introspect_object#/methods/introspect_object/args/properties/object_path"]},
"group#2bc7e33ef5a2970dbd6e4894d744c7156db5b9e565315cae4e06c930ccc40880":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2bc7e33ef5a2970dbd6e4894d744c7156db5b9e565315cae4e06c930ccc40880","unstructured":"yes","targets":["method_result:get_name_owner#/methods/get_name_owner/returns/properties/owner"]},
"group#c618af9e60629805f621b3e135c84059509b9071adaf941281391c365a2b96d2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"c618af9e60629805f621b3e135c84059509b9071adaf941281391c365a2b96d2","unstructured":"yes","targets":["method_result:introspect_object#/methods/introspect_object/returns/properties/xml"]},
"group#b17f89725e7cf94e1a69eac68ae8d4ce1dc605dd82011dc25ceec8201670039e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"b17f89725e7cf94e1a69eac68ae8d4ce1dc605dd82011dc25ceec8201670039e","unstructured":"yes","targets":["method_result:get_state#/methods/get_state/returns/properties/bus_id","state#/fields/bus_id"]},
"group#33f9e93a0fee50ff0c906ce62dd095c42a2ba59246a2a1129043625cb357d58c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"33f9e93a0fee50ff0c906ce62dd095c42a2ba59246a2a1129043625cb357d58c","unstructured":"unresolved","targets":["method_result:get_state#/methods/get_state/returns/properties/phase","state#/fields/phase"]},
"group#f7784fbd7f4e0d0c97e88e7b9e2391e2340b780159de89e9b46413e12526893b":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f7784fbd7f4e0d0c97e88e7b9e2391e2340b780159de89e9b46413e12526893b","unstructured":"yes","targets":["method_result:get_state#/methods/get_state/returns/properties/container","state#/fields/container"]},
"group#9bae1f3e089f21afb2ca7ca89f1dffcdeef1a3f7547934d732fbd3fe91244552":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9bae1f3e089f21afb2ca7ca89f1dffcdeef1a3f7547934d732fbd3fe91244552","unstructured":"yes","targets":["state#/fields/address"]},
"group#8c4e75987f72ba01a85f2946829490ad4e9c980179384c6a0c775ca0da5b7ce4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8c4e75987f72ba01a85f2946829490ad4e9c980179384c6a0c775ca0da5b7ce4","unstructured":"yes","targets":["state#/fields/owned_names"]},
"group#c63b89686cae48972eda2d31f83b1f125695524a1d1a91104c1649b8a1bf89a5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c63b89686cae48972eda2d31f83b1f125695524a1d1a91104c1649b8a1bf89a5","unstructured":"yes","targets":["state#/fields/owned_names/field_type/array"]},
"group#1ab8262793dd6a2d19b7d24ab0004953dad48b54df824dcb927adf1596935132":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1ab8262793dd6a2d19b7d24ab0004953dad48b54df824dcb927adf1596935132","unstructured":"unresolved","targets":["method_input:get_name_owner#/methods/get_name_owner/args"]},
"group#fafd2099855479cc2f25db5146d124d8a916ec6d5c79a78ac33de7c4b3906451":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"fafd2099855479cc2f25db5146d124d8a916ec6d5c79a78ac33de7c4b3906451","unstructured":"no","targets":["method_input:get_name_owner#/methods/get_name_owner/args/additionalProperties"]},
"group#b61abbeaab6652ac9ad1fcb6ac0d3473e5dd5a8fd0c517ae17fc08230d4a6445":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b61abbeaab6652ac9ad1fcb6ac0d3473e5dd5a8fd0c517ae17fc08230d4a6445","unstructured":"yes","targets":["method_input:get_name_owner#/methods/get_name_owner/args/properties/address"]},
"group#5b13371ffe24c6476073e69c5a7e5772072ed6743ed39e868c78f05ad20f7180":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5b13371ffe24c6476073e69c5a7e5772072ed6743ed39e868c78f05ad20f7180","unstructured":"unresolved","targets":["method_result:get_name_owner#/methods/get_name_owner/returns"]},
"group#7b1ed797266036c69323825c60b007dcdab3105bfa7498f6347ac8aae79c0f37":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7b1ed797266036c69323825c60b007dcdab3105bfa7498f6347ac8aae79c0f37","unstructured":"no","targets":["method_result:get_name_owner#/methods/get_name_owner/returns/additionalProperties"]},
"group#1abbcbfe4a633e8f47ccb6e46e0d3de6de7f557febfe0fe5f67875d932fb9679":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1abbcbfe4a633e8f47ccb6e46e0d3de6de7f557febfe0fe5f67875d932fb9679","unstructured":"yes","targets":["method_result:get_name_owner#/methods/get_name_owner/returns/properties/name"]},
"group#bd938c94fcdbf92c57e347eae063d39ef350c2074d9b81b50b1d2feed6b92f16":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bd938c94fcdbf92c57e347eae063d39ef350c2074d9b81b50b1d2feed6b92f16","unstructured":"no","targets":["method_result:get_name_owner#/methods/get_name_owner/returns/properties/owned"]},
"group#607f9301ad0bf2db9fc8d869730551ce2961f39ddc9fa313487a722c7501b6f9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"607f9301ad0bf2db9fc8d869730551ce2961f39ddc9fa313487a722c7501b6f9","unstructured":"unresolved","targets":["method_input:get_state#/methods/get_state/args"]},
"group#42a93361d5c3f7e211e6cb539d9135e9632dee0b385360af4c18789569cd7c99":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"42a93361d5c3f7e211e6cb539d9135e9632dee0b385360af4c18789569cd7c99","unstructured":"no","targets":["method_input:get_state#/methods/get_state/args/additionalProperties"]},
"group#0d71a613c74e41ecd15d242d63ad98e39191b38c4f7c54a9aa9ec73a69d661ce":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0d71a613c74e41ecd15d242d63ad98e39191b38c4f7c54a9aa9ec73a69d661ce","unstructured":"yes","targets":["method_result:get_state#/methods/get_state/returns"]},
"group#2f0994267d20e1f86526766a07828cbc9ef497233f380ef4b78b379724bf6312":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2f0994267d20e1f86526766a07828cbc9ef497233f380ef4b78b379724bf6312","unstructured":"yes","targets":["method_result:get_state#/methods/get_state/returns/properties/address"]},
"group#7e56b0f44e166b456fc38d7b7b5bc0b58c23a62e02b92b610075f5dd33f8cd04":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7e56b0f44e166b456fc38d7b7b5bc0b58c23a62e02b92b610075f5dd33f8cd04","unstructured":"yes","targets":["method_result:get_state#/methods/get_state/returns/properties/owned_names"]},
"group#ab31c4b3e991c9bf3486e17e8f0dd966c77a5d7161e00b1db58fd464cddb8692":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ab31c4b3e991c9bf3486e17e8f0dd966c77a5d7161e00b1db58fd464cddb8692","unstructured":"yes","targets":["method_result:get_state#/methods/get_state/returns/properties/owned_names/items"]},
"group#6a9f0c77d5d29fe2b924810e320771dabaf2fa7211acf087796500cdb7f56ff3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6a9f0c77d5d29fe2b924810e320771dabaf2fa7211acf087796500cdb7f56ff3","unstructured":"unresolved","targets":["method_input:introspect_object#/methods/introspect_object/args"]},
"group#e1e1b3525ea0770a983b38d504efad221cc1d100cbf3c3b325e109a125107840":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e1e1b3525ea0770a983b38d504efad221cc1d100cbf3c3b325e109a125107840","unstructured":"no","targets":["method_input:introspect_object#/methods/introspect_object/args/additionalProperties"]},
"group#39c59d8f21bb0504351c79421f741f0d5a876ea9d3d4db51e5f263d6699f2a0f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"39c59d8f21bb0504351c79421f741f0d5a876ea9d3d4db51e5f263d6699f2a0f","unstructured":"yes","targets":["method_input:introspect_object#/methods/introspect_object/args/properties/address"]},
"group#7a07341f5fefa056582881ed6f110a93d96c0a302482b7bb9347cdd962b2c491":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7a07341f5fefa056582881ed6f110a93d96c0a302482b7bb9347cdd962b2c491","unstructured":"yes","targets":["method_result:introspect_object#/methods/introspect_object/returns"]},
"group#f879ca834e626d8bcc4edab26391bd910632ca93076ae8e7f4b394fd70bf41cd":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f879ca834e626d8bcc4edab26391bd910632ca93076ae8e7f4b394fd70bf41cd","unstructured":"no","targets":["method_result:introspect_object#/methods/introspect_object/returns/additionalProperties"]},
"group#8ea97ebbcaa9657802fee16397cece53dd8bc3bed519650e955f9ab2f138ecf8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8ea97ebbcaa9657802fee16397cece53dd8bc3bed519650e955f9ab2f138ecf8","unstructured":"yes","targets":["method_result:introspect_object#/methods/introspect_object/returns/properties/destination"]},
"group#ac1a4649af952877852ea354c942f6a0c554b3bb8f39a7b1216062c3e4ad8235":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ac1a4649af952877852ea354c942f6a0c554b3bb8f39a7b1216062c3e4ad8235","unstructured":"yes","targets":["method_result:introspect_object#/methods/introspect_object/returns/properties/object_path"]},
"group#24b12aac5fab21468adf66feff14f5432a33eb23acb2db0d7e7d8e1c4397ee79":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"24b12aac5fab21468adf66feff14f5432a33eb23acb2db0d7e7d8e1c4397ee79","unstructured":"yes","targets":["method_input:list_names#/methods/list_names/args"]},
"group#bcaac614fa6532b0f93e1db4cbc02b4ba1409128c69706402508f0261876d1f0":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"bcaac614fa6532b0f93e1db4cbc02b4ba1409128c69706402508f0261876d1f0","unstructured":"no","targets":["method_input:list_names#/methods/list_names/args/additionalProperties"]},
"group#448283fb545fc19021d9b0c79851b051711a3ef435e54ad8af344df1d842dc4e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"448283fb545fc19021d9b0c79851b051711a3ef435e54ad8af344df1d842dc4e","unstructured":"yes","targets":["method_input:list_names#/methods/list_names/args/properties/address"]},
"group#57b76fc148761ad4414902d6a503715067e01525a98cc6a3c86546828b1ac2c8":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"57b76fc148761ad4414902d6a503715067e01525a98cc6a3c86546828b1ac2c8","unstructured":"yes","targets":["method_result:list_names#/methods/list_names/returns"]},
"group#dfe69fecd2ee3febea65781a9daa0147fd79c5d7c052c06e2e5b4730ff42bb4d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"dfe69fecd2ee3febea65781a9daa0147fd79c5d7c052c06e2e5b4730ff42bb4d","unstructured":"no","targets":["method_result:list_names#/methods/list_names/returns/additionalProperties"]},
"group#cc40c1ebf33e131eeb5427071fdc617a7ce2d0adb7efc0ed47f82f0f59aed810":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cc40c1ebf33e131eeb5427071fdc617a7ce2d0adb7efc0ed47f82f0f59aed810","unstructured":"yes","targets":["method_result:list_names#/methods/list_names/returns/properties/address"]},
"group#88cf2da3318ce7ad1c2399d3b933efbdafaaec850431b72cd806a09122e4fa75":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"88cf2da3318ce7ad1c2399d3b933efbdafaaec850431b72cd806a09122e4fa75","unstructured":"yes","targets":["method_result:list_names#/methods/list_names/returns/properties/names"]},
"group#f291d81916b5ebf87233a2fc9d75bf6cb31cb562f28b88620f6b2236724a2ea7":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f291d81916b5ebf87233a2fc9d75bf6cb31cb562f28b88620f6b2236724a2ea7","unstructured":"yes","targets":["method_result:list_names#/methods/list_names/returns/properties/names/items"]}
}"####,
    }
}
// End source-owned Jev field context.
