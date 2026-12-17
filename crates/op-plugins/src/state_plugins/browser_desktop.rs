//! Sealed policy for the browser's own workspace. The guest owns capture
//! and input; native protocol members are not callable plugin methods.

use anyhow::{Result, bail};
use async_trait::async_trait;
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

/// Desired graphics policy shared by provisioning and settings. Never a grant.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
#[schemars(inline)]
pub enum DesktopMode {
    #[default]
    Off,
    OnDemand,
}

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
    /// Committed policy for this human workspace.
    #[schemars(extend("readOnly" = true, "x-oscal-subid" = "obs.service.browser-desktop.mode@v1"))]
    pub mode: DesktopMode,
    /// Compare-and-set revision of the policy, independent of viewer activity.
    #[schemars(extend("readOnly" = true, "x-oscal-subid" = "obs.service.browser-desktop.revision@v1"))]
    pub revision: u64,
    /// Observed progress, including incomplete shutdown after switching off.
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
    /// Only for confirming a previously requested shutdown of this workspace.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(extend("writeOnly" = true, "x-opdbus-private" = true))]
    pub confirmation: Option<StopConfirmation>,
}

#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SetModeOutput {
    /// Committed state, not the requested target.
    pub state: BrowserDesktopState,
    /// Present only when no change was made and the owner must confirm.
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
