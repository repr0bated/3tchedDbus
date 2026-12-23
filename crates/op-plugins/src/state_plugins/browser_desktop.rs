//! Sealed policy for the browser's own workspace. The guest owns capture
//! and input; native protocol members are not callable plugin methods.

use anyhow::{Result, bail};
use async_trait::async_trait;
use op_cozo_store::DesktopMode;
use op_state::{ApplyResult, Checkpoint, PluginCapabilities, StateDiff, StatePlugin};
use op_state_store::{CapabilityDecl, PluginSchema, SideEffect};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use simd_json::OwnedValue as Value;

use super::plugin_scaffold_helpers::method_decl_from_schemars_with_output;

pub const PLUGIN_NAME: &str = "browser_desktop";
const VERSION: &str = "1.0.0";
pub const VIEW_CAPABILITY: &str = "cap.desktop.view@v1";
pub const START_CAPABILITY: &str = "cap.desktop.start@v1";
pub const CONTROL_CAPABILITY: &str = "cap.desktop.control@v1";
pub const CONFIGURE_CAPABILITY: &str = "cap.desktop.configure@v1";

/// Unknown is not evidence that the workspace stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DesktopPhase {
    Unknown,
    Inactive,
    Starting,
    Running,
    Attached,
    Stopping,
    StopPending,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(extend("x-oscal-category" = "service", "x-oscal-subid" = "sch.service.plugin.browser-desktop.schema@v1"))]
pub struct BrowserDesktopState {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"identity_access","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"1c521adaa22cba9ac91f86fa2ff0a11ca920cc174e0a3069cc4c7e833250bd05","unstructured":"no"} */ /// Committed policy for this human workspace.
    #[schemars(extend("readOnly" = true, "x-oscal-subid" = "obs.service.browser-desktop.mode@v1"))]
    pub mode: DesktopMode,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"structural_metadata","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ad41f6a291e07f7f178858dbb6334359bb7d2968078733199f30e40aa263bc3d","unstructured":"no"} */ /// Compare-and-set revision of the policy, independent of viewer activity.
    #[schemars(extend("readOnly" = true, "x-oscal-subid" = "obs.service.browser-desktop.revision@v1"))]
    pub revision: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"application_component","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"26f8aa3c81fdf570acd13691fba0a1d4b9eb49637ec4de7d73841004150401ec","unstructured":"no"} */ /// Observed progress, including incomplete shutdown after switching off.
    #[schemars(extend("readOnly" = true, "x-oscal-subid" = "obs.service.browser-desktop.phase@v1"))]
    pub phase: DesktopPhase,
}

/// The verified browser route supplies the entire target. Portal options,
/// handles and native file descriptors belong to the guest, not this request.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(extend("x-opdbus-xdg-portal" = portal_contract()))]
pub struct OpenDesktopInput {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum OpenDisposition {
    Existing,
    StartAccepted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DesktopAccess {
    View,
    ControlPermitted,
}

/// Admission is not evidence of usable pixels or native input permission.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OpenDesktopOutput {
    pub disposition: OpenDisposition,
    pub access: DesktopAccess,
}

/// A single-use shutdown decision, never part of the state projection.
#[derive(Serialize, Deserialize, JsonSchema)]
#[schemars(inline)]
pub struct StopConfirmation(#[schemars(length(min = 1, max = 128))] pub String);

#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SetModeInput {
    pub mode: DesktopMode,
    pub expected_revision: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"workflow_operation","ip":[10,990],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"82a6adcb25590da98407b954f6661ed5df196bd144a6d1e56f00244d9984a09e","unstructured":"yes"} */ /// Only for confirming a previously requested shutdown of this workspace.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(extend("writeOnly" = true, "x-opdbus-private" = true))]
    pub confirmation: Option<StopConfirmation>,
}

#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SetModeOutput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":230,"context":"application_component","ip":[40,960],"pii":[190,810]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"f7a56154018c849aabe2478fa92ef7bdca62c0bf606f264117f158a3de4ac92b","unstructured":"unresolved"} */ /// Committed state, not the requested target.
    pub state: BrowserDesktopState,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"workflow_operation","ip":[10,990],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fcd46a1ab9e967801baf9527acc530c2713b86bc364077f2fc606a2c800c6fec","unstructured":"yes"} */ /// Present only when no change was made and the owner must confirm.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schemars(extend("x-opdbus-private" = true))]
    pub confirmation: Option<StopConfirmation>,
}

// Upstream 1.22.2, https://github.com/flatpak/xdg-desktop-portal/tree/0340706c212713ed76c5303417dea4c6ebd8edca/data
// Import the actual D-Bus types, directions, properties and signals. Select
// only the EIS control path; never offer the alternative Notify* interfaces.
fn portal_contract() -> serde_json::Map<String, serde_json::Value> {
    let sources: [(&str, &[&str]); 4] = [
        (
            include_str!("../../../../vendor/xdg-desktop-portal/data/org.freedesktop.portal.ScreenCast.xml"),
            &["CreateSession", "SelectSources", "Start", "OpenPipeWireRemote"],
        ),
        (
            include_str!("../../../../vendor/xdg-desktop-portal/data/org.freedesktop.portal.RemoteDesktop.xml"),
            &["CreateSession", "SelectDevices", "Start", "ConnectToEIS"],
        ),
        (
            include_str!("../../../../vendor/xdg-desktop-portal/data/org.freedesktop.portal.Request.xml"),
            &["Close"],
        ),
        (
            include_str!("../../../../vendor/xdg-desktop-portal/data/org.freedesktop.portal.Session.xml"),
            &["Close"],
        ),
    ];
    sources
        .into_iter()
        .map(|(xml, permitted)| {
            let node = zbus_xml::Node::try_from(xml).expect("valid pinned XDG introspection XML");
            let [interface] = node.interfaces() else {
                panic!("expected one interface per XDG portal document");
            };
            let methods: Vec<_> = permitted
                .iter()
                .map(|name| {
                    interface
                        .methods()
                        .iter()
                        .find(|method| method.name().as_str() == *name)
                        .expect("required method missing from pinned XDG interface")
                })
                .collect();
            let members = serde_json::json!({
                "method": methods,
                "property": interface.properties(),
                "signal": interface.signals(),
            });
            (interface.name().to_string(), members)
        })
        .collect()
}

pub struct BrowserDesktopPlugin;

#[async_trait]
impl StatePlugin for BrowserDesktopPlugin {
    fn name(&self) -> &str {
        PLUGIN_NAME
    }

    fn version(&self) -> &str {
        VERSION
    }

    fn schema(&self) -> Option<PluginSchema> {
        let root = schemars::schema_for!(BrowserDesktopState);
        let mut schema = super::schemars_adapter::plugin_schema_from_json(
            PLUGIN_NAME,
            VERSION,
            "Private desktop policy and viewer admission for the bound human workspace",
            root.as_value(),
        );
        for method in [
            method_decl_from_schemars_with_output::<OpenDesktopInput, OpenDesktopOutput>(
                "open",
                SideEffect::Mutation,
                false,
                VIEW_CAPABILITY,
                "mut.service.browser-desktop.open@v1",
            ),
            method_decl_from_schemars_with_output::<SetModeInput, SetModeOutput>(
                "set_mode",
                SideEffect::Mutation,
                false,
                CONFIGURE_CAPABILITY,
                "mut.service.browser-desktop.set-mode@v1",
            ),
        ] {
            schema.methods.insert(method.name.clone(), method);
        }
        for (id, description) in [
            (VIEW_CAPABILITY, "Request a viewer for the caller's own workspace"),
            (START_CAPABILITY, "Allow an approved launch when no desktop is running"),
            (CONTROL_CAPABILITY, "Permit requesting native input on an admitted viewer"),
            (CONFIGURE_CAPABILITY, "Change graphics policy for the caller's own workspace"),
        ] {
            schema.capabilities.insert(
                id.into(),
                CapabilityDecl {
                    id: id.into(),
                    description: description.into(),
                },
            );
        }
        Some(schema.subsidiary(|_| false))
    }

    // Only the revision-checked, identity-bound mutation may change policy.
    // Generic reconciliation or rollback could bypass shutdown confirmation.
    async fn calculate_diff(&self, _current: &Value, _desired: &Value) -> Result<StateDiff> {
        bail!("desktop policy changes require browser_desktop.set_mode")
    }

    async fn apply_state(&self, _diff: &StateDiff) -> Result<ApplyResult> {
        bail!("desktop state is not writable by generic reconciliation")
    }

    async fn verify_state(&self, _desired: &Value) -> Result<bool> {
        bail!("desktop observation requires the caller's private committed state")
    }

    async fn create_checkpoint(&self) -> Result<Checkpoint> {
        bail!("a desktop session cannot be checkpointed by the state plugin")
    }

    async fn rollback(&self, _checkpoint: &Checkpoint) -> Result<()> {
        bail!("desktop policy cannot be restored outside browser_desktop.set_mode")
    }

    fn capabilities(&self) -> PluginCapabilities {
        PluginCapabilities::default()
    }
}

inventory::submit! {
    crate::default_registry::PluginReg::new(PLUGIN_NAME, |_ctx| std::sync::Arc::new(BrowserDesktopPlugin))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    async fn sealed_contract() -> PluginSchema {
        let registry = crate::DefaultPluginRegistry::new(std::sync::Arc::new(
            op_state_store::MemoryStore::new(),
        ));
        let plugin = registry.load_plugin(PLUGIN_NAME).await.unwrap();
        let blob = op_blob::try_blobify_plugin_schema(PLUGIN_NAME, plugin.schema().unwrap()).unwrap();
        let bytes = blob.seal();
        op_blob::BlobRef::from_manifest_pinned(&bytes, &blob.manifest.schema_hash)
            .unwrap()
            .state_store_schema()
            .unwrap()
    }

    #[tokio::test]
    async fn sealed_methods_accept_policy_but_not_target_or_authority() {
        let schema = sealed_contract().await;
        let open = serde_json::to_value(&schema.methods["open"].args).unwrap();
        let configure = serde_json::to_value(&schema.methods["set_mode"].args).unwrap();
        let open = jsonschema::Validator::new(&open).unwrap();
        let configure = jsonschema::Validator::new(&configure).unwrap();
        assert!(open.validate(&json!({})).is_ok());
        for invalid in [json!(null), json!([]), json!(false), json!({"mode":"on_demand"})] {
            assert!(open.validate(&invalid).is_err());
        }
        let request = json!({"mode":"on_demand", "expected_revision":1});
        assert!(configure.validate(&request).is_ok());
        let confirmed = json!({"mode":"off", "expected_revision":1, "confirmation":"one-use"});
        assert!(configure.validate(&confirmed).is_ok());
        for invalid in [
            json!({"mode":"off"}),
            json!({"expected_revision":1}),
            json!({"mode":"always", "expected_revision":1}),
            json!({"mode":"off", "expected_revision":-1}),
            json!({"mode":"off", "expected_revision":1, "confirmation":""}),
            json!({"mode":"off", "expected_revision":1, "confirmation":"a".repeat(129)}),
        ] {
            assert!(configure.validate(&invalid).is_err(), "accepted {invalid}");
        }
        for key in [
            "target", "display", "adapter", "credential", "options", "session_handle",
            "access", "start", "control", "capabilities", "extra",
        ] {
            let mut input = json!({});
            input[key] = json!("client-selected");
            assert!(open.validate(&input).is_err(), "open accepted {key}");
            let mut input = request.clone();
            input[key] = json!("client-selected");
            assert!(configure.validate(&input).is_err(), "set_mode accepted {key}");
        }
    }

    #[tokio::test]
    async fn native_members_stay_inside_the_sealed_guest_contract() {
        let schema = sealed_contract().await;
        let args = serde_json::to_value(&schema.methods["open"].args).unwrap();
        let portal = &args["x-opdbus-xdg-portal"];
        for (interface, member) in [
            ("org.freedesktop.portal.ScreenCast", "OpenPipeWireRemote"),
            ("org.freedesktop.portal.RemoteDesktop", "ConnectToEIS"),
        ] {
            let methods = portal[interface]["method"].as_array().unwrap();
            let method = methods.iter().find(|m| m["@name"] == member).unwrap();
            assert_eq!(method["arg"][0]["@type"], "o");
            assert_eq!(method["arg"][1]["@type"], "a{sv}");
            assert_eq!(method["arg"][2]["@type"], "h");
            assert_eq!(method["arg"][2]["@direction"], "out");
            assert!(!methods.iter().any(|m| m["@name"].as_str().unwrap().starts_with("Notify")));
        }
        assert_eq!(portal["org.freedesktop.portal.Request"]["signal"][0]["@name"], "Response");
        assert_eq!(portal["org.freedesktop.portal.Session"]["signal"][0]["@name"], "Closed");
        assert_eq!(schema.methods.len(), 2);
        let result = serde_json::to_value(&schema.methods["open"].returns).unwrap();
        let result = jsonschema::Validator::new(&result).unwrap();
        let mut existing = json!({"disposition":"existing", "access":"view"});
        let starting = json!({"disposition":"start_accepted", "access":"control_permitted"});
        assert!(result.validate(&existing).is_ok());
        assert!(result.validate(&starting).is_ok());
        existing["fd"] = json!(4);
        assert!(result.validate(&existing).is_err());
    }

    #[tokio::test]
    async fn no_public_state_implicit_grants_or_unconfirmed_property_writes() {
        let schema = sealed_contract().await;
        let state = simd_json::json!({"mode":"on_demand", "revision":4, "phase":"attached"});
        assert!(schema.project_public_state(&state).unwrap().is_none());
        assert!(schema.fields["mode"].read_only);
        assert!(schema.fields["revision"].read_only);
        assert!(schema.fields["phase"].read_only);
        assert!(schema.field_writes.is_empty());
        assert!(schema.capability_grants.is_empty());
        assert!(schema.validate_capability_closure().ok());
        for id in [
            "cap.desktop.view@v1",
            "cap.desktop.start@v1",
            "cap.desktop.control@v1",
            "cap.desktop.configure@v1",
        ] {
            assert!(schema.capabilities.contains_key(id));
            assert_ne!(schema.purpose.subsidiary.get(id), Some(&true));
        }
        for (name, id) in [("open", VIEW_CAPABILITY), ("set_mode", CONFIGURE_CAPABILITY)] {
            let method = &schema.methods[name];
            assert_eq!(method.side_effect, SideEffect::Mutation);
            assert_eq!(schema.resolve_method_capability(method).capability(), id);
        }
    }
}

// Source-owned Jev field context. Candidate classifications require review.
inventory::submit! {
    op_blob::field_context::PluginFieldContexts {
        plugin_id: "browser_desktop",
        contract_sha256: "36fad3721cd3ee52468b84709339894796ec17fbc3a4a9cdcf590a217549eadf",
        annotations_json: r####"{
"group#1c521adaa22cba9ac91f86fa2ff0a11ca920cc174e0a3069cc4c7e833250bd05":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"identity_access","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"1c521adaa22cba9ac91f86fa2ff0a11ca920cc174e0a3069cc4c7e833250bd05","unstructured":"no","targets":["method_result:set_mode#/methods/set_mode/returns/$defs/BrowserDesktopState/properties/mode","state#/fields/mode"]},
"group#ad41f6a291e07f7f178858dbb6334359bb7d2968078733199f30e40aa263bc3d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"structural_metadata","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ad41f6a291e07f7f178858dbb6334359bb7d2968078733199f30e40aa263bc3d","unstructured":"no","targets":["method_result:set_mode#/methods/set_mode/returns/$defs/BrowserDesktopState/properties/revision","state#/fields/revision"]},
"group#26f8aa3c81fdf570acd13691fba0a1d4b9eb49637ec4de7d73841004150401ec":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"application_component","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"26f8aa3c81fdf570acd13691fba0a1d4b9eb49637ec4de7d73841004150401ec","unstructured":"no","targets":["method_result:set_mode#/methods/set_mode/returns/$defs/BrowserDesktopState/properties/phase","state#/fields/phase"]},
"group#82a6adcb25590da98407b954f6661ed5df196bd144a6d1e56f00244d9984a09e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"workflow_operation","ip":[10,990],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"82a6adcb25590da98407b954f6661ed5df196bd144a6d1e56f00244d9984a09e","unstructured":"yes","targets":["method_input:set_mode#/methods/set_mode/args/properties/confirmation"]},
"group#f7a56154018c849aabe2478fa92ef7bdca62c0bf606f264117f158a3de4ac92b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":230,"context":"application_component","ip":[40,960],"pii":[190,810]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"f7a56154018c849aabe2478fa92ef7bdca62c0bf606f264117f158a3de4ac92b","unstructured":"unresolved","targets":["method_result:set_mode#/methods/set_mode/returns/properties/state"]},
"group#fcd46a1ab9e967801baf9527acc530c2713b86bc364077f2fc606a2c800c6fec":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"workflow_operation","ip":[10,990],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fcd46a1ab9e967801baf9527acc530c2713b86bc364077f2fc606a2c800c6fec","unstructured":"yes","targets":["method_result:set_mode#/methods/set_mode/returns/properties/confirmation"]},
"group#1d911b936c47be6e507f255a4d583d030890e2753c6b1d24fa57ac92670c5c56":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"identity_access","ip":[50,960],"pii":[260,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1d911b936c47be6e507f255a4d583d030890e2753c6b1d24fa57ac92670c5c56","unstructured":"unresolved","targets":["method_input:open#/methods/open/args"]},
"group#37050685627280be3db5738f5d8728faa4077fc1ebe73a40435bb47391c5f152":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"code_schema","ip":[30,980],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"37050685627280be3db5738f5d8728faa4077fc1ebe73a40435bb47391c5f152","unstructured":"no","targets":["method_input:open#/methods/open/args/additionalProperties"]},
"group#7513a0add656736c8847bed8a523df94192a580600732585ea6da4b15fc4d5ba":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"identity_access","ip":[20,990],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7513a0add656736c8847bed8a523df94192a580600732585ea6da4b15fc4d5ba","unstructured":"unresolved","targets":["method_result:open#/methods/open/returns"]},
"group#9ed0d8088f9ffb5154910ae16a3717411d3b4304e78876ee8b258a74b821a372":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"identity_access","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9ed0d8088f9ffb5154910ae16a3717411d3b4304e78876ee8b258a74b821a372","unstructured":"yes","targets":["method_result:open#/methods/open/returns/$defs/DesktopAccess"]},
"group#a194b9021e3277f2405dac9bb84f01c345c0b64b99091b3a499352208c7db4dd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"code_schema","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a194b9021e3277f2405dac9bb84f01c345c0b64b99091b3a499352208c7db4dd","unstructured":"yes","targets":["method_result:open#/methods/open/returns/$defs/OpenDisposition"]},
"group#746d6fd6f066c68e21168366dd650e87945704d93d8b1aee88e0cf3cc479fd26":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"structural_metadata","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"746d6fd6f066c68e21168366dd650e87945704d93d8b1aee88e0cf3cc479fd26","unstructured":"no","targets":["method_result:open#/methods/open/returns/additionalProperties"]},
"group#2259c21c21b7a80420e580828010f0c01b1af698cc6ba1429de6207f66db0ad8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"identity_access","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2259c21c21b7a80420e580828010f0c01b1af698cc6ba1429de6207f66db0ad8","unstructured":"unresolved","targets":["method_result:open#/methods/open/returns/properties/access"]},
"group#c7df64e27c0062be2caeda76eb9d82ef86ef3ba50715228d7deecf11404830b2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"identity_access","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c7df64e27c0062be2caeda76eb9d82ef86ef3ba50715228d7deecf11404830b2","unstructured":"unresolved","targets":["method_result:open#/methods/open/returns/properties/disposition"]},
"group#2ff78a1009568949a92c47efdfa5fc10880594901bf52cece17c5f7437e138be":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":200,"context":"code_schema","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2ff78a1009568949a92c47efdfa5fc10880594901bf52cece17c5f7437e138be","unstructured":"yes","targets":["method_input:set_mode#/methods/set_mode/args"]},
"group#212e8ba82f437e247e963ca55cb60381e6e4945536987e29f9b59a5366eab671":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"212e8ba82f437e247e963ca55cb60381e6e4945536987e29f9b59a5366eab671","unstructured":"no","targets":["method_input:set_mode#/methods/set_mode/args/additionalProperties"]},
"group#0028daccf07ac15c205db2453f446e09be892f4f2744f3315d91ed1cdf4ac8e2":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":260,"context":"structural_metadata","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0028daccf07ac15c205db2453f446e09be892f4f2744f3315d91ed1cdf4ac8e2","unstructured":"no","targets":["method_input:set_mode#/methods/set_mode/args/properties/expected_revision"]},
"group#1ac8099b639abc17c6522a61a440d73088824ffcfe11e226d3e998931f7d40fa":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"application_component","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1ac8099b639abc17c6522a61a440d73088824ffcfe11e226d3e998931f7d40fa","unstructured":"yes","targets":["method_input:set_mode#/methods/set_mode/args/properties/mode"]},
"group#2573de965402de963a3a267eed77333f6530e9bb8ead4b8fc5ca5a6eb05f2850":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":280,"context":"code_schema","ip":[20,980],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2573de965402de963a3a267eed77333f6530e9bb8ead4b8fc5ca5a6eb05f2850","unstructured":"yes","targets":["method_result:set_mode#/methods/set_mode/returns"]},
"group#3ae386e0eec51ec5e2d23127965cdef2de2ec564aafbfdf6ef074ab5a4f03644":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"code_schema","ip":[20,980],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3ae386e0eec51ec5e2d23127965cdef2de2ec564aafbfdf6ef074ab5a4f03644","unstructured":"unresolved","targets":["method_result:set_mode#/methods/set_mode/returns/$defs/BrowserDesktopState"]},
"group#646af73018684ed7f4a4f8c5ce338be95b5e5d04c3ead9a23ed3f0c99be67793":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"code_schema","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"646af73018684ed7f4a4f8c5ce338be95b5e5d04c3ead9a23ed3f0c99be67793","unstructured":"no","targets":["method_result:set_mode#/methods/set_mode/returns/$defs/BrowserDesktopState/additionalProperties"]},
"group#002403444137a4da8029aa43e9efd6169026a1d346a647a172545066a8b453c7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"structural_metadata","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"002403444137a4da8029aa43e9efd6169026a1d346a647a172545066a8b453c7","unstructured":"yes","targets":["method_result:set_mode#/methods/set_mode/returns/$defs/DesktopPhase"]},
"group#36a84b07d1679224c75202d156077e758c30cb17af78753044767c25cfa1c7d2":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"code_schema","ip":[30,970],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"36a84b07d1679224c75202d156077e758c30cb17af78753044767c25cfa1c7d2","unstructured":"no","targets":["method_result:set_mode#/methods/set_mode/returns/additionalProperties"]}
}"####,
    }
}
// End source-owned Jev field context.
