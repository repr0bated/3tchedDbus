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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"identity_access","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"c7ca6c633677454442219ff6bbc2ab33eed98312976af17f5f6cd1c76256b619","st":[19,350,3],"unstructured":"no","semantic_type_hint":"unknown"} */ /// Committed policy for this human workspace.
    #[schemars(extend("readOnly" = true, "x-oscal-subid" = "obs.service.browser-desktop.mode@v1"))]
    pub mode: DesktopMode,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"structural_metadata","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ed6cb28c4c3429428847441cbb1d6fce8108fbe57d296fff7d1413d3a89b4fba","st":[76,870,3],"unstructured":"no","semantic_type_hint":"version"} */ /// Compare-and-set revision of the policy, independent of viewer activity.
    #[schemars(extend("readOnly" = true, "x-oscal-subid" = "obs.service.browser-desktop.revision@v1"))]
    pub revision: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"application_component","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"7caf9ed347efda8904b6071332698c6cfa04c76fa349bbebfe244da06817819c","st":[64,990,3],"unstructured":"no","semantic_type_hint":"status"} */ /// Observed progress, including incomplete shutdown after switching off.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"workflow_operation","ip":[10,990],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f9a14a4bbe264ee1675205f8d53261e05861dd177e218e96e5bd62710d36413f","st":[66,860,3],"unstructured":"yes","semantic_type_hint":"text"} */ /// Only for confirming a previously requested shutdown of this workspace.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(extend("writeOnly" = true, "x-opdbus-private" = true))]
    pub confirmation: Option<StopConfirmation>,
}

#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SetModeOutput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":230,"context":"application_component","ip":[40,960],"pii":[190,810]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"dfbfbdc9fd6d252e98c57d95c992a1533edd6748c43a04c4a94a049fae2ad03a","st":[65,730,3],"unstructured":"unresolved","semantic_type_hint":"structured_record"} */ /// Committed state, not the requested target.
    pub state: BrowserDesktopState,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"workflow_operation","ip":[10,990],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"57d8883cd4ee0aba7ce049667d1998e643e4f3f7cd5bd826cc500b2cdada2c04","st":[66,700,3],"unstructured":"yes","semantic_type_hint":"text"} */ /// Present only when no change was made and the owner must confirm.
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
"group#c7ca6c633677454442219ff6bbc2ab33eed98312976af17f5f6cd1c76256b619":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"identity_access","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"c7ca6c633677454442219ff6bbc2ab33eed98312976af17f5f6cd1c76256b619","st":[19,350,3],"unstructured":"no","targets":["method_result:set_mode#/methods/set_mode/returns/$defs/BrowserDesktopState/properties/mode","state#/fields/mode"]},
"group#ed6cb28c4c3429428847441cbb1d6fce8108fbe57d296fff7d1413d3a89b4fba":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"structural_metadata","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ed6cb28c4c3429428847441cbb1d6fce8108fbe57d296fff7d1413d3a89b4fba","st":[76,870,3],"unstructured":"no","targets":["method_result:set_mode#/methods/set_mode/returns/$defs/BrowserDesktopState/properties/revision","state#/fields/revision"]},
"group#7caf9ed347efda8904b6071332698c6cfa04c76fa349bbebfe244da06817819c":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"application_component","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"7caf9ed347efda8904b6071332698c6cfa04c76fa349bbebfe244da06817819c","st":[64,990,3],"unstructured":"no","targets":["method_result:set_mode#/methods/set_mode/returns/$defs/BrowserDesktopState/properties/phase","state#/fields/phase"]},
"group#f9a14a4bbe264ee1675205f8d53261e05861dd177e218e96e5bd62710d36413f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"workflow_operation","ip":[10,990],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f9a14a4bbe264ee1675205f8d53261e05861dd177e218e96e5bd62710d36413f","st":[66,860,3],"unstructured":"yes","targets":["method_input:set_mode#/methods/set_mode/args/properties/confirmation"]},
"group#dfbfbdc9fd6d252e98c57d95c992a1533edd6748c43a04c4a94a049fae2ad03a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":230,"context":"application_component","ip":[40,960],"pii":[190,810]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"dfbfbdc9fd6d252e98c57d95c992a1533edd6748c43a04c4a94a049fae2ad03a","st":[65,730,3],"unstructured":"unresolved","targets":["method_result:set_mode#/methods/set_mode/returns/properties/state"]},
"group#57d8883cd4ee0aba7ce049667d1998e643e4f3f7cd5bd826cc500b2cdada2c04":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"workflow_operation","ip":[10,990],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"57d8883cd4ee0aba7ce049667d1998e643e4f3f7cd5bd826cc500b2cdada2c04","st":[66,700,3],"unstructured":"yes","targets":["method_result:set_mode#/methods/set_mode/returns/properties/confirmation"]},
"group#284116c81aaf9083b9d879abc8358ccb3e96dad81ba8ad6ded303d9d1fc33afd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"identity_access","ip":[50,960],"pii":[260,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"284116c81aaf9083b9d879abc8358ccb3e96dad81ba8ad6ded303d9d1fc33afd","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:open#/methods/open/args"]},
"group#535cb7a7b717c2707a6905042716cc9474d635c8564a818df4f628e491b8d76b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"code_schema","ip":[30,980],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"535cb7a7b717c2707a6905042716cc9474d635c8564a818df4f628e491b8d76b","st":[58,1000,2],"unstructured":"no","targets":["method_input:open#/methods/open/args/additionalProperties"]},
"group#a7ad5591cae850b0680055a3537bd9950d79ff0e2478c07c5399355188f3fece":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"identity_access","ip":[20,990],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a7ad5591cae850b0680055a3537bd9950d79ff0e2478c07c5399355188f3fece","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:open#/methods/open/returns"]},
"group#d79b6b9f923dcea8e5b566b469eacd3d63c0dce3d29164320394a018d128998e":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"identity_access","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d79b6b9f923dcea8e5b566b469eacd3d63c0dce3d29164320394a018d128998e","st":[47,530,3],"unstructured":"yes","targets":["method_result:open#/methods/open/returns/$defs/DesktopAccess"]},
"group#fa0abdc8631671cd168c9a598533035672b1ab138d5a8442a50d5a052ffa8995":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"code_schema","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fa0abdc8631671cd168c9a598533035672b1ab138d5a8442a50d5a052ffa8995","st":[64,590,3],"unstructured":"yes","targets":["method_result:open#/methods/open/returns/$defs/OpenDisposition"]},
"group#dda3f9e40a42249192a7d67f576bc4aa4d83d64b5bd9751316a218780f950d12":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"structural_metadata","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dda3f9e40a42249192a7d67f576bc4aa4d83d64b5bd9751316a218780f950d12","st":[58,1000,2],"unstructured":"no","targets":["method_result:open#/methods/open/returns/additionalProperties"]},
"group#9692e055376edc6c3154eee5dbc104f162f06ecfb7271c0180f0e8b350954cf9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"identity_access","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9692e055376edc6c3154eee5dbc104f162f06ecfb7271c0180f0e8b350954cf9","st":[59,490,3],"unstructured":"unresolved","targets":["method_result:open#/methods/open/returns/properties/access"]},
"group#5506f4587d6cac5188687a4919a48141d3784e218d51c6c9e551e1611f11e8ac":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"identity_access","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5506f4587d6cac5188687a4919a48141d3784e218d51c6c9e551e1611f11e8ac","st":[59,500,3],"unstructured":"unresolved","targets":["method_result:open#/methods/open/returns/properties/disposition"]},
"group#b5a6c9a73d87b719412a7184dd94011be8e706b1ded79d6dc889ef9e4c7fae11":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":200,"context":"code_schema","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b5a6c9a73d87b719412a7184dd94011be8e706b1ded79d6dc889ef9e4c7fae11","st":[65,1000,2],"unstructured":"yes","targets":["method_input:set_mode#/methods/set_mode/args"]},
"group#ac8faddfd8f27a9cf418ad235f5cb9b955b3febf509298ffe939d52de3f52b8f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ac8faddfd8f27a9cf418ad235f5cb9b955b3febf509298ffe939d52de3f52b8f","st":[58,1000,2],"unstructured":"no","targets":["method_input:set_mode#/methods/set_mode/args/additionalProperties"]},
"group#8fdff86972684601e940848e15c503aaf42f474387f3b72f4a47a66e7dc9abf7":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":260,"context":"structural_metadata","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8fdff86972684601e940848e15c503aaf42f474387f3b72f4a47a66e7dc9abf7","st":[76,560,3],"unstructured":"no","targets":["method_input:set_mode#/methods/set_mode/args/properties/expected_revision"]},
"group#e0c1bcb48597dca82eecb810a2cee096df357f0b52766169ce3b2ce6750d7b82":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"application_component","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e0c1bcb48597dca82eecb810a2cee096df357f0b52766169ce3b2ce6750d7b82","st":[19,260,3],"unstructured":"yes","targets":["method_input:set_mode#/methods/set_mode/args/properties/mode"]},
"group#562e4f1ce42317dc313215590ddc8c2b552d7d2dabef7c6cda09b35fdcd3edf8":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":280,"context":"code_schema","ip":[20,980],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"562e4f1ce42317dc313215590ddc8c2b552d7d2dabef7c6cda09b35fdcd3edf8","st":[65,1000,2],"unstructured":"yes","targets":["method_result:set_mode#/methods/set_mode/returns"]},
"group#1c3f022022af2106173b8011c0bacf886025331093ffbf5ef5c9ff47c0945d31":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"code_schema","ip":[20,980],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1c3f022022af2106173b8011c0bacf886025331093ffbf5ef5c9ff47c0945d31","st":[65,990,3],"unstructured":"unresolved","targets":["method_result:set_mode#/methods/set_mode/returns/$defs/BrowserDesktopState"]},
"group#d77e548ef042d14f6edd5a3af6bd2684657457c7c2c8922210729aeff02478b6":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"code_schema","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d77e548ef042d14f6edd5a3af6bd2684657457c7c2c8922210729aeff02478b6","st":[58,1000,2],"unstructured":"no","targets":["method_result:set_mode#/methods/set_mode/returns/$defs/BrowserDesktopState/additionalProperties"]},
"group#11bd8793f977abf9ed6eb40a3e4c21d95d6fb0d51734f58ec138037723b1ab96":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"structural_metadata","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"11bd8793f977abf9ed6eb40a3e4c21d95d6fb0d51734f58ec138037723b1ab96","st":[64,980,3],"unstructured":"yes","targets":["method_result:set_mode#/methods/set_mode/returns/$defs/DesktopPhase"]},
"group#6f93d325d9e3c8efac23fef4e02b80b27cf79f9bb7f2dfbd47e006ae1c205192":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"code_schema","ip":[30,970],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6f93d325d9e3c8efac23fef4e02b80b27cf79f9bb7f2dfbd47e006ae1c205192","st":[58,1000,2],"unstructured":"no","targets":["method_result:set_mode#/methods/set_mode/returns/additionalProperties"]}
}"####,
    }
}
// End source-owned Jev field context.
