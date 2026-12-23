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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[10,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"302eb9972a6d2c72115d46eac01fe87c5366a4094f482602493855f2d9840a6e","unstructured":"yes"} */ /// Session bus address; omission selects the caller's own bus.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f96066ae2b4e052568cb352955db614e46524a772496b380708ca6c35fc62f59","unstructured":"yes"} */ /// Well-known bus name to resolve, e.g. `org.opdbus.v1.plugins`.
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct IntrospectObjectInput {
    #[serde(default = "default_address")]
    pub address: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"infrastructure","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2c9468d89013f25806970bdd197a83eee53df97e156b02cf0b66b4a2d3e025de","unstructured":"yes"} */ /// Destination bus name that owns the object.
    pub destination: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[20,980],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"448ebc294743455900161e7eba1a79e54d0c1516838d4581f538fffedfd20274","unstructured":"yes"} */ /// Absolute object path, e.g. `/org/opdbus/v1/plugins/identity_sled`.
    pub object_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NameOwnerOutput {
    pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[20,980],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"56f7cf99b74785d19ea6a2baf61ccb61b95271e3673fa997d87ac3cf6d731e21","unstructured":"yes"} */ /// Unique connection name of the owner, empty when the name is unowned.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"code_schema","ip":[110,900],"pii":[180,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"b28cd9d5867b9fef5facf5108027a890a25a5315f9380004840abb352b73a4e8","unstructured":"yes"} */ /// Introspection XML exactly as the destination returned it.
    pub xml: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.software.plugin.session-bus.schema@v1"))]
#[schemars(extend("x-oscal-category" = "service"))]
pub struct SessionBusState {
    #[schemars(extend("readOnly" = true))]
    pub address: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"eb7a3fbad9c0a76ece9a66b3aba05f051d784872afa99111885b4ab80ebf67c7","unstructured":"yes"} */ /// Kernel-assigned bus identifier (`org.freedesktop.DBus` `BusID`).
    #[schemars(extend("readOnly" = true))]
    pub bus_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"acba608b0d39a8a6ffd27710bd99550876bffbf413c9ed601e4b48e571d312c8","unstructured":"unresolved"} */ /// listening or absent; reported by the host bus owner.
    #[schemars(extend("readOnly" = true))]
    pub phase: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ca73471f85de258bb4057e2b2ee326b9d3c1fa9bca16c1d9f71df8f9ad25e5b4","unstructured":"yes"} */ /// Incus instance native name this bus serves; empty on the shared bus.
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
"group#302eb9972a6d2c72115d46eac01fe87c5366a4094f482602493855f2d9840a6e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[10,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"302eb9972a6d2c72115d46eac01fe87c5366a4094f482602493855f2d9840a6e","unstructured":"yes","targets":["method_input:get_state#/methods/get_state/args/properties/address"]},
"group#f96066ae2b4e052568cb352955db614e46524a772496b380708ca6c35fc62f59":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f96066ae2b4e052568cb352955db614e46524a772496b380708ca6c35fc62f59","unstructured":"yes","targets":["method_input:get_name_owner#/methods/get_name_owner/args/properties/name"]},
"group#2c9468d89013f25806970bdd197a83eee53df97e156b02cf0b66b4a2d3e025de":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"infrastructure","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2c9468d89013f25806970bdd197a83eee53df97e156b02cf0b66b4a2d3e025de","unstructured":"yes","targets":["method_input:introspect_object#/methods/introspect_object/args/properties/destination"]},
"group#448ebc294743455900161e7eba1a79e54d0c1516838d4581f538fffedfd20274":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[20,980],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"448ebc294743455900161e7eba1a79e54d0c1516838d4581f538fffedfd20274","unstructured":"yes","targets":["method_input:introspect_object#/methods/introspect_object/args/properties/object_path"]},
"group#56f7cf99b74785d19ea6a2baf61ccb61b95271e3673fa997d87ac3cf6d731e21":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[20,980],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"56f7cf99b74785d19ea6a2baf61ccb61b95271e3673fa997d87ac3cf6d731e21","unstructured":"yes","targets":["method_result:get_name_owner#/methods/get_name_owner/returns/properties/owner"]},
"group#b28cd9d5867b9fef5facf5108027a890a25a5315f9380004840abb352b73a4e8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"code_schema","ip":[110,900],"pii":[180,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"b28cd9d5867b9fef5facf5108027a890a25a5315f9380004840abb352b73a4e8","unstructured":"yes","targets":["method_result:introspect_object#/methods/introspect_object/returns/properties/xml"]},
"group#eb7a3fbad9c0a76ece9a66b3aba05f051d784872afa99111885b4ab80ebf67c7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"eb7a3fbad9c0a76ece9a66b3aba05f051d784872afa99111885b4ab80ebf67c7","unstructured":"yes","targets":["method_result:get_state#/methods/get_state/returns/properties/bus_id","state#/fields/bus_id"]},
"group#acba608b0d39a8a6ffd27710bd99550876bffbf413c9ed601e4b48e571d312c8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"acba608b0d39a8a6ffd27710bd99550876bffbf413c9ed601e4b48e571d312c8","unstructured":"unresolved","targets":["method_result:get_state#/methods/get_state/returns/properties/phase","state#/fields/phase"]},
"group#ca73471f85de258bb4057e2b2ee326b9d3c1fa9bca16c1d9f71df8f9ad25e5b4":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ca73471f85de258bb4057e2b2ee326b9d3c1fa9bca16c1d9f71df8f9ad25e5b4","unstructured":"yes","targets":["method_result:get_state#/methods/get_state/returns/properties/container","state#/fields/container"]},
"group#f2b700f72bef91e20f1335ce15b80e97df2cbcfa585eee84fb21f7a3257965ff":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"identity_access","ip":[10,990],"pii":[170,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f2b700f72bef91e20f1335ce15b80e97df2cbcfa585eee84fb21f7a3257965ff","unstructured":"yes","targets":["state#/fields/address"]},
"group#1b6ed400e07d45d7060a89925c4e1f6cdb8c8b4897588590aac9db1522aa6abf":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"identity_access","ip":[20,980],"pii":[360,630]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1b6ed400e07d45d7060a89925c4e1f6cdb8c8b4897588590aac9db1522aa6abf","unstructured":"yes","targets":["state#/fields/owned_names"]},
"group#5aded44239b61cdad6942689cb32d6b63f5eaf045b7b4229e509728a8311b6ba":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"identity_access","ip":[30,970],"pii":[320,680]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5aded44239b61cdad6942689cb32d6b63f5eaf045b7b4229e509728a8311b6ba","unstructured":"yes","targets":["state#/fields/owned_names/field_type/array"]},
"group#913d61edb665221f02a359e1869d6a1c7dc8dba73a7d69895875824ae02fbad5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"code_schema","ip":[30,970],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"913d61edb665221f02a359e1869d6a1c7dc8dba73a7d69895875824ae02fbad5","unstructured":"unresolved","targets":["method_input:get_name_owner#/methods/get_name_owner/args"]},
"group#193925b5b0cb18586609f6079d2aba5e4977b06b32fa3eccd8a548a17b2373b6":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"code_schema","ip":[30,970],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"193925b5b0cb18586609f6079d2aba5e4977b06b32fa3eccd8a548a17b2373b6","unstructured":"no","targets":["method_input:get_name_owner#/methods/get_name_owner/args/additionalProperties"]},
"group#1f283511d191d929819ce04dc33220189d1b0f838f891fcb19fff0a41f5a0fec":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"identity_access","ip":[20,980],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1f283511d191d929819ce04dc33220189d1b0f838f891fcb19fff0a41f5a0fec","unstructured":"yes","targets":["method_input:get_name_owner#/methods/get_name_owner/args/properties/address"]},
"group#3bad90294f6439b243060007a4a4695ee0cb93732b9192c88e85ad3ee7eabd0d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"code_schema","ip":[30,970],"pii":[250,750]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3bad90294f6439b243060007a4a4695ee0cb93732b9192c88e85ad3ee7eabd0d","unstructured":"unresolved","targets":["method_result:get_name_owner#/methods/get_name_owner/returns"]},
"group#7f7e95aa79a9b6bdc516f236e9b444c756e0d51f88c26fd80ea29c88ce869e49":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"structural_metadata","ip":[20,980],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7f7e95aa79a9b6bdc516f236e9b444c756e0d51f88c26fd80ea29c88ce869e49","unstructured":"no","targets":["method_result:get_name_owner#/methods/get_name_owner/returns/additionalProperties"]},
"group#537fc715c69cf3190cfaee21591ae8316f4a9f7a9df436abcc28c3078679cf55":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"infrastructure","ip":[30,980],"pii":[230,770]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"537fc715c69cf3190cfaee21591ae8316f4a9f7a9df436abcc28c3078679cf55","unstructured":"yes","targets":["method_result:get_name_owner#/methods/get_name_owner/returns/properties/name"]},
"group#040de890a1a36baf959eb8495a4fa33907b1bfb99d3fe4565474cddd230f43ce":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"identity_access","ip":[10,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"040de890a1a36baf959eb8495a4fa33907b1bfb99d3fe4565474cddd230f43ce","unstructured":"no","targets":["method_result:get_name_owner#/methods/get_name_owner/returns/properties/owned"]},
"group#2dde0ddfc331bfba973420c115df18b2f5e3f7d102e53512c21d0fbaf298090c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"structural_metadata","ip":[30,970],"pii":[190,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2dde0ddfc331bfba973420c115df18b2f5e3f7d102e53512c21d0fbaf298090c","unstructured":"unresolved","targets":["method_input:get_state#/methods/get_state/args"]},
"group#ad75ef1e41566ed7f6eaafc78ca1428a8d25bf73ec9dd010bb6f0e78a905047d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"code_schema","ip":[30,970],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ad75ef1e41566ed7f6eaafc78ca1428a8d25bf73ec9dd010bb6f0e78a905047d","unstructured":"no","targets":["method_input:get_state#/methods/get_state/args/additionalProperties"]},
"group#0059617b30b572cd805ba15fa8d59ff8d64c6f049ca16e1a468ce804c95b6456":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"infrastructure","ip":[20,980],"pii":[170,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0059617b30b572cd805ba15fa8d59ff8d64c6f049ca16e1a468ce804c95b6456","unstructured":"yes","targets":["method_result:get_state#/methods/get_state/returns"]},
"group#c50e25d5079606bb013f67a1957e750f6bd04ab6412bc4072f4b4ae3a90db552":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"infrastructure","ip":[10,990],"pii":[100,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c50e25d5079606bb013f67a1957e750f6bd04ab6412bc4072f4b4ae3a90db552","unstructured":"yes","targets":["method_result:get_state#/methods/get_state/returns/properties/address"]},
"group#8a453a47e5c201543fa374348430e7b09686732de9ad3b5a93604841f27ee297":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"infrastructure","ip":[20,980],"pii":[260,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8a453a47e5c201543fa374348430e7b09686732de9ad3b5a93604841f27ee297","unstructured":"yes","targets":["method_result:get_state#/methods/get_state/returns/properties/owned_names"]},
"group#56900ac18a8c4e578f41ee44361be7e078aa1fd84557a21a16644a388e49f382":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"infrastructure","ip":[20,980],"pii":[300,720]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"56900ac18a8c4e578f41ee44361be7e078aa1fd84557a21a16644a388e49f382","unstructured":"yes","targets":["method_result:get_state#/methods/get_state/returns/properties/owned_names/items"]},
"group#a6754ed72d84daccf992f5fd671ca183db05cf73046514afcc40683fc951e623":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"code_schema","ip":[40,960],"pii":[260,750]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a6754ed72d84daccf992f5fd671ca183db05cf73046514afcc40683fc951e623","unstructured":"unresolved","targets":["method_input:introspect_object#/methods/introspect_object/args"]},
"group#a948d690f76624c74707c477c1cf4703ac994dfa72b8c512d7363d288a5f88fd":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"code_schema","ip":[20,980],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a948d690f76624c74707c477c1cf4703ac994dfa72b8c512d7363d288a5f88fd","unstructured":"no","targets":["method_input:introspect_object#/methods/introspect_object/args/additionalProperties"]},
"group#08387f133e1066f4b2155cd77ff5bd0a732fad012203df6c94ea0d90f59b09f5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"infrastructure","ip":[20,980],"pii":[240,770]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"08387f133e1066f4b2155cd77ff5bd0a732fad012203df6c94ea0d90f59b09f5","unstructured":"yes","targets":["method_input:introspect_object#/methods/introspect_object/args/properties/address"]},
"group#0d4b9ae5c43c95c7aa58f30d16753fe6c23fab230291977f7f7488ba5299aa69":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"code_schema","ip":[60,950],"pii":[220,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0d4b9ae5c43c95c7aa58f30d16753fe6c23fab230291977f7f7488ba5299aa69","unstructured":"yes","targets":["method_result:introspect_object#/methods/introspect_object/returns"]},
"group#507cd3d08763435515f57632a840b4c81eb4d312a60191e8f55aae8ccbc05905":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"code_schema","ip":[30,970],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"507cd3d08763435515f57632a840b4c81eb4d312a60191e8f55aae8ccbc05905","unstructured":"no","targets":["method_result:introspect_object#/methods/introspect_object/returns/additionalProperties"]},
"group#0d6b1482e75d1df2c350d753c6aabcfccfc0d838496ed509367e20c4732ac0d1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"infrastructure","ip":[20,980],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0d6b1482e75d1df2c350d753c6aabcfccfc0d838496ed509367e20c4732ac0d1","unstructured":"yes","targets":["method_result:introspect_object#/methods/introspect_object/returns/properties/destination"]},
"group#3e3c19f73ff750be5abb1b8be003ef221b46f53f2bbadffed1eacdd00687b718":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"infrastructure","ip":[30,980],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3e3c19f73ff750be5abb1b8be003ef221b46f53f2bbadffed1eacdd00687b718","unstructured":"yes","targets":["method_result:introspect_object#/methods/introspect_object/returns/properties/object_path"]},
"group#0408b159fdcb7558836cfd9e886cd66561033cf64dde7b14c63fd635920f605a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"code_schema","ip":[40,970],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0408b159fdcb7558836cfd9e886cd66561033cf64dde7b14c63fd635920f605a","unstructured":"yes","targets":["method_input:list_names#/methods/list_names/args"]},
"group#f338a113dc3ad56054998a8c4d587201bc3118de82ce4ed8c102b0877c437491":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"code_schema","ip":[20,980],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f338a113dc3ad56054998a8c4d587201bc3118de82ce4ed8c102b0877c437491","unstructured":"no","targets":["method_input:list_names#/methods/list_names/args/additionalProperties"]},
"group#0e5b79693af169a8e0b99d6c757cd80ba9657b192e2646816f84dba5f80e8487":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"infrastructure","ip":[20,980],"pii":[200,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0e5b79693af169a8e0b99d6c757cd80ba9657b192e2646816f84dba5f80e8487","unstructured":"yes","targets":["method_input:list_names#/methods/list_names/args/properties/address"]},
"group#fdf27ceaf6f7ca1a05413fac8744fadaac516ab141d9aa77fafb9bb9256211af":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"infrastructure","ip":[30,970],"pii":[300,700]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"fdf27ceaf6f7ca1a05413fac8744fadaac516ab141d9aa77fafb9bb9256211af","unstructured":"yes","targets":["method_result:list_names#/methods/list_names/returns"]},
"group#a5a481d3dae9e6e7063e8e1957719db256549670a27e3fefc26cd344b74a9e96":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[20,980],"pii":[90,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a5a481d3dae9e6e7063e8e1957719db256549670a27e3fefc26cd344b74a9e96","unstructured":"no","targets":["method_result:list_names#/methods/list_names/returns/additionalProperties"]},
"group#e3fb46df36cba76d507259bec46817fc80bc34034956c66fa86c7f0255c5163b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[10,990],"pii":[190,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e3fb46df36cba76d507259bec46817fc80bc34034956c66fa86c7f0255c5163b","unstructured":"yes","targets":["method_result:list_names#/methods/list_names/returns/properties/address"]},
"group#149a01d07be300e2d4b45812c76d68e919c61c339490bd36a7ad15f1b5cbbc74":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[30,980],"pii":[370,650]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"149a01d07be300e2d4b45812c76d68e919c61c339490bd36a7ad15f1b5cbbc74","unstructured":"yes","targets":["method_result:list_names#/methods/list_names/returns/properties/names"]},
"group#c1810768b86178b8a28c19fc4f7f269210d98f38828ce88817360d09c174066e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"infrastructure","ip":[40,960],"pii":[160,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c1810768b86178b8a28c19fc4f7f269210d98f38828ce88817360d09c174066e","unstructured":"yes","targets":["method_result:list_names#/methods/list_names/returns/properties/names/items"]}
}"####,
    }
}
// End source-owned Jev field context.
