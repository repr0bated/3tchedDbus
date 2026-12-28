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
    /// Session bus address; omission selects the caller's own bus.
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
    /// Well-known bus name to resolve, e.g. `org.opdbus.v1.plugins`.
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct IntrospectObjectInput {
    #[serde(default = "default_address")]
    pub address: String,
    /// Destination bus name that owns the object.
    pub destination: String,
    /// Absolute object path, e.g. `/org/opdbus/v1/plugins/identity_sled`.
    pub object_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NameOwnerOutput {
    pub name: String,
    /// Unique connection name of the owner, empty when the name is unowned.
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
    /// Introspection XML exactly as the destination returned it.
    pub xml: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.software.plugin.session-bus.schema@v1"))]
#[schemars(extend("x-oscal-category" = "service"))]
pub struct SessionBusState {
    #[schemars(extend("readOnly" = true))]
    pub address: String,
    /// Kernel-assigned bus identifier (`org.freedesktop.DBus` `BusID`).
    #[schemars(extend("readOnly" = true))]
    pub bus_id: String,
    /// listening or absent; reported by the host bus owner.
    #[schemars(extend("readOnly" = true))]
    pub phase: String,
    /// Incus instance native name this bus serves; empty on the shared bus.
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
        annotations_json: r####"{"version":2,"runs":[{"model":"jev-1.16.0","questions_sha256":"ccbfe5b0f3852cf895b03e49d8f616019e7b471535a6ecde2ba77def254c27a3","date":"2026-12-28"}],"categories":["coding_vcs_software_architecture","identifiers_references","enumerations_sets_choice","text_markup_structured_content"],"types":["ipc_interface","name","container_ref","enum","xml"],"restricted_reasons":[],"labels":[
{"run":0,"secret":["no",30,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_input:get_name_owner#/methods/get_name_owner/args"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",60,"schema"],"restricted":"no","targets":["method_input:get_name_owner#/methods/get_name_owner/args/additionalProperties"]},
{"run":0,"category":0,"secret":["no",20,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_input:get_name_owner#/methods/get_name_owner/args/properties/address"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:get_name_owner#/methods/get_name_owner/args/properties/name"]},
{"run":0,"secret":["no",150,"contents"],"personal":["no",120,"contents"],"restricted":"no","targets":["method_input:get_state#/methods/get_state/args"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_input:get_state#/methods/get_state/args/additionalProperties"]},
{"run":0,"category":1,"secret":["no",80,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:get_state#/methods/get_state/args/properties/address"]},
{"run":0,"secret":["no",150,"contents"],"personal":["no",70,"contents"],"restricted":"no","targets":["method_input:introspect_object#/methods/introspect_object/args"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_input:introspect_object#/methods/introspect_object/args/additionalProperties"]},
{"run":0,"category":0,"type":[0,740],"secret":["no",30,"model"],"personal":["no",60,"model"],"restricted":"no","targets":["method_input:introspect_object#/methods/introspect_object/args/properties/address"]},
{"run":0,"category":1,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:introspect_object#/methods/introspect_object/args/properties/destination"]},
{"run":0,"category":0,"type":[0,900],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:introspect_object#/methods/introspect_object/args/properties/object_path"]},
{"run":0,"secret":["unresolved",90,"contents"],"personal":["unresolved",80,"contents"],"restricted":"unresolved","targets":["method_input:list_names#/methods/list_names/args"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_input:list_names#/methods/list_names/args/additionalProperties"]},
{"run":0,"category":1,"secret":["no",30,"panel"],"personal":["no",340,"panel"],"restricted":"unresolved","targets":["method_input:list_names#/methods/list_names/args/properties/address"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",60,"contents"],"restricted":"no","targets":["method_result:get_name_owner#/methods/get_name_owner/returns"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",240,"schema"],"restricted":"no","targets":["method_result:get_name_owner#/methods/get_name_owner/returns/additionalProperties"]},
{"run":0,"category":1,"type":[1,950],"secret":["no",20,"model"],"personal":["no",140,"model"],"restricted":"no","targets":["method_result:get_name_owner#/methods/get_name_owner/returns/properties/name"]},
{"run":0,"category":2,"secret":["no",10,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_result:get_name_owner#/methods/get_name_owner/returns/properties/owned"]},
{"run":0,"category":1,"secret":["no",10,"model"],"personal":["no",110,"model"],"restricted":"no","targets":["method_result:get_name_owner#/methods/get_name_owner/returns/properties/owner"]},
{"run":0,"secret":["no",360,"contents"],"personal":["no",140,"contents"],"restricted":"no","targets":["method_result:get_state#/methods/get_state/returns"]},
{"run":0,"category":0,"secret":["no",50,"model"],"personal":["no",40,"model"],"restricted":"no","targets":["method_result:get_state#/methods/get_state/returns/properties/address"]},
{"run":0,"category":1,"secret":["no",20,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_result:get_state#/methods/get_state/returns/properties/bus_id","state#/fields/bus_id"]},
{"run":0,"category":1,"type":[2,920],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_state#/methods/get_state/returns/properties/container","state#/fields/container"]},
{"run":0,"category":1,"type":[1,890],"secret":["no",20,"contents"],"personal":["no",140,"contents"],"restricted":"no","targets":["method_result:get_state#/methods/get_state/returns/properties/owned_names"]},
{"run":0,"category":1,"type":[1,920],"secret":["no",20,"model"],"personal":["no",70,"model"],"restricted":"no","targets":["method_result:get_state#/methods/get_state/returns/properties/owned_names/items"]},
{"run":0,"category":2,"type":[3,880],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_state#/methods/get_state/returns/properties/phase","state#/fields/phase"]},
{"run":0,"secret":["unresolved",210,"contents"],"personal":["unresolved",80,"contents"],"restricted":"unresolved","targets":["method_result:introspect_object#/methods/introspect_object/returns"]},
{"run":0,"secret":["no",50,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_result:introspect_object#/methods/introspect_object/returns/additionalProperties"]},
{"run":0,"category":1,"secret":["no",30,"model"],"personal":["no",40,"model"],"restricted":"no","targets":["method_result:introspect_object#/methods/introspect_object/returns/properties/destination"]},
{"run":0,"category":0,"type":[0,880],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:introspect_object#/methods/introspect_object/returns/properties/object_path"]},
{"run":0,"category":3,"type":[4,950],"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:introspect_object#/methods/introspect_object/returns/properties/xml"]},
{"run":0,"secret":["unresolved",150,"contents"],"personal":["unresolved",70,"contents"],"restricted":"unresolved","targets":["method_result:list_names#/methods/list_names/returns"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_result:list_names#/methods/list_names/returns/additionalProperties"]},
{"run":0,"category":0,"secret":["no",70,"model"],"personal":["no",260,"model"],"restricted":"unresolved","targets":["method_result:list_names#/methods/list_names/returns/properties/address"]},
{"run":0,"category":1,"type":[1,710],"secret":["unresolved",20,"contents"],"personal":["unresolved",460,"contents"],"restricted":"unresolved","targets":["method_result:list_names#/methods/list_names/returns/properties/names"]},
{"run":0,"category":1,"type":[1,870],"secret":["no",10,"model"],"personal":["no",80,"model"],"restricted":"no","targets":["method_result:list_names#/methods/list_names/returns/properties/names/items"]},
{"run":0,"category":1,"secret":["no",40,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["state#/fields/address"]},
{"run":0,"category":1,"type":[1,830],"secret":["unresolved",20,"contents"],"personal":["unresolved",50,"contents"],"restricted":"unresolved","targets":["state#/fields/owned_names"]},
{"run":0,"category":1,"type":[1,800],"secret":["no",30,"model"],"personal":["no",260,"model"],"restricted":"unresolved","targets":["state#/fields/owned_names/field_type/array"]}
]}"####,
    }
}
// End source-owned Jev field context.
