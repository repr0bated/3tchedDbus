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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[10,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6c1c482b4f7081f344fa30f49167d736411ca7dabe32f12e98f6040492a564bd","st":[57,310,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Session bus address; omission selects the caller's own bus.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"49444e00c951268b79cbe4e1fa85dbea5b9b7490170dfe1e83c034e74c4b7d7e","st":[57,490,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Well-known bus name to resolve, e.g. `org.opdbus.v1.plugins`.
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct IntrospectObjectInput {
    #[serde(default = "default_address")]
    pub address: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"infrastructure","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"53b1f1fa49847f0c73a48dd5d4b6a2a0c7faf6e39657e0beca5e07d0f3859fb5","st":[57,630,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Destination bus name that owns the object.
    pub destination: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[20,980],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"378c24456f4c3d76afff846ba41b327a2ff36e4d801c0e0a564a5781387d25a5","st":[57,790,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Absolute object path, e.g. `/org/opdbus/v1/plugins/identity_sled`.
    pub object_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NameOwnerOutput {
    pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[20,980],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"247e77e715fdffbd1a92315cb3da59261b803e9611e090c40acaebebd2a860a2","st":[24,450,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Unique connection name of the owner, empty when the name is unowned.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"code_schema","ip":[110,900],"pii":[180,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"a7124a12fd4232464196694cfcbe21e1339de78f419ecca8998ff67514329e87","st":[15,650,3],"unstructured":"yes","semantic_type_hint":"document_content"} */ /// Introspection XML exactly as the destination returned it.
    pub xml: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.software.plugin.session-bus.schema@v1"))]
#[schemars(extend("x-oscal-category" = "service"))]
pub struct SessionBusState {
    #[schemars(extend("readOnly" = true))]
    pub address: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"cb2cba9f081333d7e9800a0ce263712204e70b96c84a084e4f99ffee602d7bf2","st":[57,580,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Kernel-assigned bus identifier (`org.freedesktop.DBus` `BusID`).
    #[schemars(extend("readOnly" = true))]
    pub bus_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"7aa69fe30bbcd4768beea689f3c36d66457235c2330d71df7347301299a0ed04","st":[64,990,3],"unstructured":"unresolved","semantic_type_hint":"status"} */ /// listening or absent; reported by the host bus owner.
    #[schemars(extend("readOnly" = true))]
    pub phase: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"50bb400076d3d71c6fdd4d3633c0b1d8bf2ab53d5f0daf2edcec2dd7677edb65","st":[28,450,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Incus instance native name this bus serves; empty on the shared bus.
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
"group#6c1c482b4f7081f344fa30f49167d736411ca7dabe32f12e98f6040492a564bd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[10,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6c1c482b4f7081f344fa30f49167d736411ca7dabe32f12e98f6040492a564bd","st":[57,310,3],"unstructured":"yes","targets":["method_input:get_state#/methods/get_state/args/properties/address"]},
"group#49444e00c951268b79cbe4e1fa85dbea5b9b7490170dfe1e83c034e74c4b7d7e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"49444e00c951268b79cbe4e1fa85dbea5b9b7490170dfe1e83c034e74c4b7d7e","st":[57,490,3],"unstructured":"yes","targets":["method_input:get_name_owner#/methods/get_name_owner/args/properties/name"]},
"group#53b1f1fa49847f0c73a48dd5d4b6a2a0c7faf6e39657e0beca5e07d0f3859fb5":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"infrastructure","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"53b1f1fa49847f0c73a48dd5d4b6a2a0c7faf6e39657e0beca5e07d0f3859fb5","st":[57,630,3],"unstructured":"yes","targets":["method_input:introspect_object#/methods/introspect_object/args/properties/destination"]},
"group#378c24456f4c3d76afff846ba41b327a2ff36e4d801c0e0a564a5781387d25a5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[20,980],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"378c24456f4c3d76afff846ba41b327a2ff36e4d801c0e0a564a5781387d25a5","st":[57,790,3],"unstructured":"yes","targets":["method_input:introspect_object#/methods/introspect_object/args/properties/object_path"]},
"group#247e77e715fdffbd1a92315cb3da59261b803e9611e090c40acaebebd2a860a2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[20,980],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"247e77e715fdffbd1a92315cb3da59261b803e9611e090c40acaebebd2a860a2","st":[24,450,3],"unstructured":"yes","targets":["method_result:get_name_owner#/methods/get_name_owner/returns/properties/owner"]},
"group#a7124a12fd4232464196694cfcbe21e1339de78f419ecca8998ff67514329e87":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"code_schema","ip":[110,900],"pii":[180,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"a7124a12fd4232464196694cfcbe21e1339de78f419ecca8998ff67514329e87","st":[15,650,3],"unstructured":"yes","targets":["method_result:introspect_object#/methods/introspect_object/returns/properties/xml"]},
"group#cb2cba9f081333d7e9800a0ce263712204e70b96c84a084e4f99ffee602d7bf2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"cb2cba9f081333d7e9800a0ce263712204e70b96c84a084e4f99ffee602d7bf2","st":[57,580,3],"unstructured":"yes","targets":["method_result:get_state#/methods/get_state/returns/properties/bus_id","state#/fields/bus_id"]},
"group#7aa69fe30bbcd4768beea689f3c36d66457235c2330d71df7347301299a0ed04":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"7aa69fe30bbcd4768beea689f3c36d66457235c2330d71df7347301299a0ed04","st":[64,990,3],"unstructured":"unresolved","targets":["method_result:get_state#/methods/get_state/returns/properties/phase","state#/fields/phase"]},
"group#50bb400076d3d71c6fdd4d3633c0b1d8bf2ab53d5f0daf2edcec2dd7677edb65":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"50bb400076d3d71c6fdd4d3633c0b1d8bf2ab53d5f0daf2edcec2dd7677edb65","st":[28,450,3],"unstructured":"yes","targets":["method_result:get_state#/methods/get_state/returns/properties/container","state#/fields/container"]},
"group#b645917745f46fdc6c5ab5060e219e0e4c38a314bd59690ceecb559559ed4200":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"identity_access","ip":[10,990],"pii":[170,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b645917745f46fdc6c5ab5060e219e0e4c38a314bd59690ceecb559559ed4200","st":[70,710,3],"unstructured":"yes","targets":["state#/fields/address"]},
"group#27cfeb661aa17c59710f53d4329fa2e31e14c8812a9856717559bf1a88d9576a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"identity_access","ip":[20,980],"pii":[360,630]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"27cfeb661aa17c59710f53d4329fa2e31e14c8812a9856717559bf1a88d9576a","st":[3,1000,3],"unstructured":"yes","targets":["state#/fields/owned_names"]},
"group#792595f1876f0e8975019e65f5aeb017d3254bea94cc5df064290085b7be54e7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"identity_access","ip":[30,970],"pii":[320,680]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"792595f1876f0e8975019e65f5aeb017d3254bea94cc5df064290085b7be54e7","st":[66,420,3],"unstructured":"yes","targets":["state#/fields/owned_names/field_type/array"]},
"group#73f0b5d140459fe9eda5053e6abeeef63313e36e276d05aca5fed1d7a3d68f17":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"code_schema","ip":[30,970],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"73f0b5d140459fe9eda5053e6abeeef63313e36e276d05aca5fed1d7a3d68f17","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:get_name_owner#/methods/get_name_owner/args"]},
"group#e3d27f71a6e0e2524c16b2a4372c9b8e37bff1221b4ec19652a7670529af1a26":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"code_schema","ip":[30,970],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e3d27f71a6e0e2524c16b2a4372c9b8e37bff1221b4ec19652a7670529af1a26","st":[58,1000,2],"unstructured":"no","targets":["method_input:get_name_owner#/methods/get_name_owner/args/additionalProperties"]},
"group#7ad6a5ebe8a2f9703682ef6e2b2f0aadf46e79c73f93891570a715fcd610f5aa":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"identity_access","ip":[20,980],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7ad6a5ebe8a2f9703682ef6e2b2f0aadf46e79c73f93891570a715fcd610f5aa","st":[70,700,3],"unstructured":"yes","targets":["method_input:get_name_owner#/methods/get_name_owner/args/properties/address"]},
"group#72ef6e71d9b75e56b53d65b6392556b3d94484df2974b88bc61182059cd5b90d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"code_schema","ip":[30,970],"pii":[250,750]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"72ef6e71d9b75e56b53d65b6392556b3d94484df2974b88bc61182059cd5b90d","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:get_name_owner#/methods/get_name_owner/returns"]},
"group#de58a3e2833638e721848e45664a2e9f0bcdf7f423bb6560db9f1413891f25f0":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"structural_metadata","ip":[20,980],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"de58a3e2833638e721848e45664a2e9f0bcdf7f423bb6560db9f1413891f25f0","st":[58,1000,2],"unstructured":"no","targets":["method_result:get_name_owner#/methods/get_name_owner/returns/additionalProperties"]},
"group#1494b656b4357be3845fbc506b0ed8a7f5196f9abfa38dba23174e66b86a8c2a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"infrastructure","ip":[30,980],"pii":[230,770]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1494b656b4357be3845fbc506b0ed8a7f5196f9abfa38dba23174e66b86a8c2a","st":[66,380,3],"unstructured":"yes","targets":["method_result:get_name_owner#/methods/get_name_owner/returns/properties/name"]},
"group#5bb609b84d7cd3a790fac6978fe5a4443e3bd158215db635e1668dac91717177":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"identity_access","ip":[10,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5bb609b84d7cd3a790fac6978fe5a4443e3bd158215db635e1668dac91717177","st":[1,1000,3],"unstructured":"no","targets":["method_result:get_name_owner#/methods/get_name_owner/returns/properties/owned"]},
"group#207040775331c05940bc5f3cf97d50916ed8082476403ed340e051f91e5aefad":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"structural_metadata","ip":[30,970],"pii":[190,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"207040775331c05940bc5f3cf97d50916ed8082476403ed340e051f91e5aefad","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:get_state#/methods/get_state/args"]},
"group#a78c1c5c1e18a65d37cf217179b9d15b07c1df7f9ecf0f94011ab31ec01a2dc5":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"code_schema","ip":[30,970],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a78c1c5c1e18a65d37cf217179b9d15b07c1df7f9ecf0f94011ab31ec01a2dc5","st":[58,1000,2],"unstructured":"no","targets":["method_input:get_state#/methods/get_state/args/additionalProperties"]},
"group#4646a8aeb8b93d7b6a739eff995aea50f910bd128d7c28101a65c8480f13ac0a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"infrastructure","ip":[20,980],"pii":[170,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4646a8aeb8b93d7b6a739eff995aea50f910bd128d7c28101a65c8480f13ac0a","st":[65,1000,2],"unstructured":"yes","targets":["method_result:get_state#/methods/get_state/returns"]},
"group#883f0887150cd62db5e2c2058874ab765467fcb34e91a756f46b704b8da3d7db":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"infrastructure","ip":[10,990],"pii":[100,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"883f0887150cd62db5e2c2058874ab765467fcb34e91a756f46b704b8da3d7db","st":[70,710,3],"unstructured":"yes","targets":["method_result:get_state#/methods/get_state/returns/properties/address"]},
"group#895a24bc4334e871c3e06b5cfe25066d8f21b8bcd82b13917bf96006eabe98f9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"infrastructure","ip":[20,980],"pii":[260,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"895a24bc4334e871c3e06b5cfe25066d8f21b8bcd82b13917bf96006eabe98f9","st":[3,1000,3],"unstructured":"yes","targets":["method_result:get_state#/methods/get_state/returns/properties/owned_names"]},
"group#915ca967781c8b1e027004be8f3c6628612fd34b9a118a738c3d711c76e60af8":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"infrastructure","ip":[20,980],"pii":[300,720]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"915ca967781c8b1e027004be8f3c6628612fd34b9a118a738c3d711c76e60af8","st":[66,670,3],"unstructured":"yes","targets":["method_result:get_state#/methods/get_state/returns/properties/owned_names/items"]},
"group#bb8b68faa8ccb999e47e2fab2c4c27de796ac7872703272e2ffca6ede6281ddc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"code_schema","ip":[40,960],"pii":[260,750]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"bb8b68faa8ccb999e47e2fab2c4c27de796ac7872703272e2ffca6ede6281ddc","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:introspect_object#/methods/introspect_object/args"]},
"group#8c5dc1fcdf7f2faccdb7bd428b4a9c46a4cbbfc8c136e53dbc7cf8fc14c6d8d3":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"code_schema","ip":[20,980],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8c5dc1fcdf7f2faccdb7bd428b4a9c46a4cbbfc8c136e53dbc7cf8fc14c6d8d3","st":[58,1000,2],"unstructured":"no","targets":["method_input:introspect_object#/methods/introspect_object/args/additionalProperties"]},
"group#e4bbd7a3b8b6ce65a42a80dd76c6ee824d8ff41635de01ad442bdb7f5699a59f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"infrastructure","ip":[20,980],"pii":[240,770]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e4bbd7a3b8b6ce65a42a80dd76c6ee824d8ff41635de01ad442bdb7f5699a59f","st":[70,620,3],"unstructured":"yes","targets":["method_input:introspect_object#/methods/introspect_object/args/properties/address"]},
"group#e2ecf86e9fe287fd1d85d5450d994ed228dc5a8b941dd194cbcfc352e0cf756e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"code_schema","ip":[60,950],"pii":[220,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e2ecf86e9fe287fd1d85d5450d994ed228dc5a8b941dd194cbcfc352e0cf756e","st":[65,1000,2],"unstructured":"yes","targets":["method_result:introspect_object#/methods/introspect_object/returns"]},
"group#e51b2e03e95815f1afa9ddd34dccc09813d2ade62b850e259ccb77475bf654c3":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"code_schema","ip":[30,970],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e51b2e03e95815f1afa9ddd34dccc09813d2ade62b850e259ccb77475bf654c3","st":[58,1000,2],"unstructured":"no","targets":["method_result:introspect_object#/methods/introspect_object/returns/additionalProperties"]},
"group#8e8d6b938e95669342a6e606c310a83ad3516d444fde57ccf51802b16e122752":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"infrastructure","ip":[20,980],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8e8d6b938e95669342a6e606c310a83ad3516d444fde57ccf51802b16e122752","st":[70,460,3],"unstructured":"yes","targets":["method_result:introspect_object#/methods/introspect_object/returns/properties/destination"]},
"group#d8d5c7f7978dc19802713791cd98086e84b4b45f32dbacdd2b0b49f639d1d163":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"infrastructure","ip":[30,980],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d8d5c7f7978dc19802713791cd98086e84b4b45f32dbacdd2b0b49f639d1d163","st":[57,360,3],"unstructured":"yes","targets":["method_result:introspect_object#/methods/introspect_object/returns/properties/object_path"]},
"group#dfda0a409f2135e1d48169843077019d0e70a185203b12852a51ce068605bb76":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"code_schema","ip":[40,970],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"dfda0a409f2135e1d48169843077019d0e70a185203b12852a51ce068605bb76","st":[65,1000,2],"unstructured":"yes","targets":["method_input:list_names#/methods/list_names/args"]},
"group#8f4db09f20febdc56b7ecd32fbb8d49f0eb9a9721963ede98c6a4914be31264e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"code_schema","ip":[20,980],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8f4db09f20febdc56b7ecd32fbb8d49f0eb9a9721963ede98c6a4914be31264e","st":[58,1000,2],"unstructured":"no","targets":["method_input:list_names#/methods/list_names/args/additionalProperties"]},
"group#861e1722310ae8240392365c7f6769200479471eb8388859eabfaf498e94a0c9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"infrastructure","ip":[20,980],"pii":[200,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"861e1722310ae8240392365c7f6769200479471eb8388859eabfaf498e94a0c9","st":[70,690,3],"unstructured":"yes","targets":["method_input:list_names#/methods/list_names/args/properties/address"]},
"group#571b56be850e054b55ae51c1757fa466098e7b897b4a9591d6dbe1f7e49cb765":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"infrastructure","ip":[30,970],"pii":[300,700]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"571b56be850e054b55ae51c1757fa466098e7b897b4a9591d6dbe1f7e49cb765","st":[65,1000,2],"unstructured":"yes","targets":["method_result:list_names#/methods/list_names/returns"]},
"group#53065d2d445f285eb16fcc3cec9b9417783d38e444b113ef1f366951165d8c23":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[20,980],"pii":[90,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"53065d2d445f285eb16fcc3cec9b9417783d38e444b113ef1f366951165d8c23","st":[58,1000,2],"unstructured":"no","targets":["method_result:list_names#/methods/list_names/returns/additionalProperties"]},
"group#a04cefe9c8dc42dc330c86d8e8aec49fc4ce10339ddbd6c930694f6c7bbcabc7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[10,990],"pii":[190,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a04cefe9c8dc42dc330c86d8e8aec49fc4ce10339ddbd6c930694f6c7bbcabc7","st":[70,740,3],"unstructured":"yes","targets":["method_result:list_names#/methods/list_names/returns/properties/address"]},
"group#c5ae70c6a63597a45f711ae386e4752c5edf18a7690a8c4b39ecc578ed198cd9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[30,980],"pii":[370,650]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c5ae70c6a63597a45f711ae386e4752c5edf18a7690a8c4b39ecc578ed198cd9","st":[3,990,3],"unstructured":"yes","targets":["method_result:list_names#/methods/list_names/returns/properties/names"]},
"group#2c31a1f76e791e6b2998154b1a7a43adc447e8a638fc77381e5cf2088de80453":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"infrastructure","ip":[40,960],"pii":[160,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2c31a1f76e791e6b2998154b1a7a43adc447e8a638fc77381e5cf2088de80453","st":[66,440,3],"unstructured":"yes","targets":["method_result:list_names#/methods/list_names/returns/properties/names/items"]}
}"####,
    }
}
// End source-owned Jev field context.
