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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"identity_access","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"8cc6563dc3fa1904d6c361675dbdeedbff0f26091e6122b726e57df71bc0fea1","st":[19,350,3],"unstructured":"no","semantic_type_hint":"unknown"} */ /// Committed policy for this human workspace.
    #[schemars(extend("readOnly" = true, "x-oscal-subid" = "obs.service.browser-desktop.mode@v1"))]
    pub mode: DesktopMode,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"structural_metadata","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8c0d508ea3bc0c4f7a49866431702414115cefa95e01f113538970023802b227","st":[76,870,3],"unstructured":"no","semantic_type_hint":"version"} */ /// Compare-and-set revision of the policy, independent of viewer activity.
    #[schemars(extend("readOnly" = true, "x-oscal-subid" = "obs.service.browser-desktop.revision@v1"))]
    pub revision: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"application_component","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"b63c5341fd2d67e636d5eefc58230a8e7af0128e314b5b785299929c7227de0c","st":[64,990,3],"unstructured":"no","semantic_type_hint":"status"} */ /// Observed progress, including incomplete shutdown after switching off.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"workflow_operation","ip":[10,990],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"59207d62f977774377bc7a21589760026ddec6ced76eae0c16e4596b3e76d96d","st":[66,860,3],"unstructured":"yes","semantic_type_hint":"text"} */ /// Only for confirming a previously requested shutdown of this workspace.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(extend("writeOnly" = true, "x-opdbus-private" = true))]
    pub confirmation: Option<StopConfirmation>,
}

#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SetModeOutput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":230,"context":"application_component","ip":[40,960],"pii":[190,810]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"0b4f43d00be777521e4f420d20f81feca5fea8d80a1a240842a41066001e6406","st":[65,730,3],"unstructured":"unresolved","semantic_type_hint":"structured_record"} */ /// Committed state, not the requested target.
    pub state: BrowserDesktopState,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"workflow_operation","ip":[10,990],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2d69b9d62c6381cb1db285c90d8b3d93f6af877a52a5da6e74525cf24571947c","st":[66,700,3],"unstructured":"yes","semantic_type_hint":"text"} */ /// Present only when no change was made and the owner must confirm.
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
"group#8cc6563dc3fa1904d6c361675dbdeedbff0f26091e6122b726e57df71bc0fea1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"identity_access","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"8cc6563dc3fa1904d6c361675dbdeedbff0f26091e6122b726e57df71bc0fea1","st":[19,350,3],"unstructured":"no","targets":["method_result:set_mode#/methods/set_mode/returns/$defs/BrowserDesktopState/properties/mode","state#/fields/mode"]},
"group#8c0d508ea3bc0c4f7a49866431702414115cefa95e01f113538970023802b227":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"structural_metadata","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8c0d508ea3bc0c4f7a49866431702414115cefa95e01f113538970023802b227","st":[76,870,3],"unstructured":"no","targets":["method_result:set_mode#/methods/set_mode/returns/$defs/BrowserDesktopState/properties/revision","state#/fields/revision"]},
"group#b63c5341fd2d67e636d5eefc58230a8e7af0128e314b5b785299929c7227de0c":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"application_component","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"b63c5341fd2d67e636d5eefc58230a8e7af0128e314b5b785299929c7227de0c","st":[64,990,3],"unstructured":"no","targets":["method_result:set_mode#/methods/set_mode/returns/$defs/BrowserDesktopState/properties/phase","state#/fields/phase"]},
"group#59207d62f977774377bc7a21589760026ddec6ced76eae0c16e4596b3e76d96d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"workflow_operation","ip":[10,990],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"59207d62f977774377bc7a21589760026ddec6ced76eae0c16e4596b3e76d96d","st":[66,860,3],"unstructured":"yes","targets":["method_input:set_mode#/methods/set_mode/args/properties/confirmation"]},
"group#0b4f43d00be777521e4f420d20f81feca5fea8d80a1a240842a41066001e6406":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":230,"context":"application_component","ip":[40,960],"pii":[190,810]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"0b4f43d00be777521e4f420d20f81feca5fea8d80a1a240842a41066001e6406","st":[65,730,3],"unstructured":"unresolved","targets":["method_result:set_mode#/methods/set_mode/returns/properties/state"]},
"group#2d69b9d62c6381cb1db285c90d8b3d93f6af877a52a5da6e74525cf24571947c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"workflow_operation","ip":[10,990],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2d69b9d62c6381cb1db285c90d8b3d93f6af877a52a5da6e74525cf24571947c","st":[66,700,3],"unstructured":"yes","targets":["method_result:set_mode#/methods/set_mode/returns/properties/confirmation"]},
"group#45edbdaf3fb7588e59c83a1f7d7f8b087f95cb680679ae44d355c2a9ea0ae1cc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"identity_access","ip":[50,960],"pii":[260,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"45edbdaf3fb7588e59c83a1f7d7f8b087f95cb680679ae44d355c2a9ea0ae1cc","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:open#/methods/open/args"]},
"group#15465b26078032a00765b22d1a9bb21bd9ded0b90ebe649db3987e655774330e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"code_schema","ip":[30,980],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"15465b26078032a00765b22d1a9bb21bd9ded0b90ebe649db3987e655774330e","st":[58,1000,2],"unstructured":"no","targets":["method_input:open#/methods/open/args/additionalProperties"]},
"group#9a040dddb6c3f7fe22bb814deb79bc06f7427051d74e9f19cc3761ca932e7634":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"identity_access","ip":[20,990],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9a040dddb6c3f7fe22bb814deb79bc06f7427051d74e9f19cc3761ca932e7634","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:open#/methods/open/returns"]},
"group#6bddc0a8f1ee88ae98bc553ccae81466e95de91cea2cb597f5159a2ccce8d22f":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"identity_access","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6bddc0a8f1ee88ae98bc553ccae81466e95de91cea2cb597f5159a2ccce8d22f","st":[47,530,3],"unstructured":"yes","targets":["method_result:open#/methods/open/returns/$defs/DesktopAccess"]},
"group#b5e1829f8e8552d2aa67dc0f270c4b4dbd0f2daebf8f0f4c69c998d7214c0188":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"code_schema","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b5e1829f8e8552d2aa67dc0f270c4b4dbd0f2daebf8f0f4c69c998d7214c0188","st":[64,590,3],"unstructured":"yes","targets":["method_result:open#/methods/open/returns/$defs/OpenDisposition"]},
"group#df58a6e6e40e2d95d035f34db7fe6dde1f3f122154da76ba3ee68bb26473f810":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"structural_metadata","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"df58a6e6e40e2d95d035f34db7fe6dde1f3f122154da76ba3ee68bb26473f810","st":[58,1000,2],"unstructured":"no","targets":["method_result:open#/methods/open/returns/additionalProperties"]},
"group#c9e1398fa51251284192d274bf64816edbef27a903903c0ea7479265c1a4c2ce":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"identity_access","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c9e1398fa51251284192d274bf64816edbef27a903903c0ea7479265c1a4c2ce","st":[59,490,3],"unstructured":"unresolved","targets":["method_result:open#/methods/open/returns/properties/access"]},
"group#8f786057c9dbb059bc1d0636b52d7e562cb560ea901b63b58cd73a7b4bad7e96":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"identity_access","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8f786057c9dbb059bc1d0636b52d7e562cb560ea901b63b58cd73a7b4bad7e96","st":[59,500,3],"unstructured":"unresolved","targets":["method_result:open#/methods/open/returns/properties/disposition"]},
"group#f526729abe3f5f01524beccd32259f338681bd8199d759240adf851a5dbd13a6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":200,"context":"code_schema","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f526729abe3f5f01524beccd32259f338681bd8199d759240adf851a5dbd13a6","st":[65,1000,2],"unstructured":"yes","targets":["method_input:set_mode#/methods/set_mode/args"]},
"group#254c72527896511a75583f62da1e2513557a86e6699944bf0a1c4c2141670021":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"254c72527896511a75583f62da1e2513557a86e6699944bf0a1c4c2141670021","st":[58,1000,2],"unstructured":"no","targets":["method_input:set_mode#/methods/set_mode/args/additionalProperties"]},
"group#eb9711d7074d117cdb26f5996cafcffa23453e5c8ca39ef075402b2b06f86612":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":260,"context":"structural_metadata","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"eb9711d7074d117cdb26f5996cafcffa23453e5c8ca39ef075402b2b06f86612","st":[76,560,3],"unstructured":"no","targets":["method_input:set_mode#/methods/set_mode/args/properties/expected_revision"]},
"group#fb7d4abf0ac333c90fb17a4f44745334180904d1e9a074970fc235f7b4ac39de":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"application_component","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fb7d4abf0ac333c90fb17a4f44745334180904d1e9a074970fc235f7b4ac39de","st":[19,260,3],"unstructured":"yes","targets":["method_input:set_mode#/methods/set_mode/args/properties/mode"]},
"group#8c62c0d7fdf23a8154483bca6123ff56ede2e50f42a6bc1815936982ae6c5e81":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":280,"context":"code_schema","ip":[20,980],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8c62c0d7fdf23a8154483bca6123ff56ede2e50f42a6bc1815936982ae6c5e81","st":[65,1000,2],"unstructured":"yes","targets":["method_result:set_mode#/methods/set_mode/returns"]},
"group#b29beee05a22ae9206f01b79eb5a2dca77467014017d3feee3b6f7681a03b37c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"code_schema","ip":[20,980],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b29beee05a22ae9206f01b79eb5a2dca77467014017d3feee3b6f7681a03b37c","st":[65,990,3],"unstructured":"unresolved","targets":["method_result:set_mode#/methods/set_mode/returns/$defs/BrowserDesktopState"]},
"group#69288864f225fda58e93f5e797c3ae7b64b018da1abf469528f793a2e8d583e3":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"code_schema","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"69288864f225fda58e93f5e797c3ae7b64b018da1abf469528f793a2e8d583e3","st":[58,1000,2],"unstructured":"no","targets":["method_result:set_mode#/methods/set_mode/returns/$defs/BrowserDesktopState/additionalProperties"]},
"group#1de915f8ec89f7895129a682d6e39e6b9f053c006d76a33e3f3ac969cb9d8848":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"structural_metadata","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"1de915f8ec89f7895129a682d6e39e6b9f053c006d76a33e3f3ac969cb9d8848","st":[64,980,3],"unstructured":"yes","targets":["method_result:set_mode#/methods/set_mode/returns/$defs/DesktopPhase"]},
"group#3c0d7a3db706ffd066f68b451e6b364e18183af364940e0fef4b865a8c773a84":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"code_schema","ip":[30,970],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3c0d7a3db706ffd066f68b451e6b364e18183af364940e0fef4b865a8c773a84","st":[58,1000,2],"unstructured":"no","targets":["method_result:set_mode#/methods/set_mode/returns/additionalProperties"]}
}"####,
    }
}
// End source-owned Jev field context.
