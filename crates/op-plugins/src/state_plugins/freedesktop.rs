//! FreeDesktop Plugin
//!
//! Implements FreeDesktop D-Bus standards support including:
//! - org.freedesktop.DBus.ObjectManager
//! - org.freedesktop.DBus.Properties
//! - org.freedesktop.DBus.Introspectable
//! - org.freedesktop.DBus.Peer
//!
//! This plugin follows the canonical path convention:
//! - D-Bus Path: /org/opdbus/v1/plugins/freedesktop
//! - Interface: org.opdbus.v1.PluginV1
//! - Schema: this plugin's Rust declaration.
//!
//! ## Architecture
//!
//! The bridge executes these standard operations against canonical sealed
//! OP-DBUS plugin objects. The descriptor tables below describe FreeDesktop
//! metadata; they do not grant arbitrary external D-Bus access.
//!
//! ## Canonical Path Compliance
//!
//! This plugin uses the canonical paths as defined in `crate::canonical`:
//! - Object path prefix: `/org/opdbus/v1/plugins/`
//! - Interface: `org.opdbus.v1.PluginV1`
//!
//! Legacy paths like `/opdbus/v1/plugins/` or `/org/opdbus/v1/plugin/plugins/`
//! are normalized to the canonical prefix by `crate::canonical::normalize_plugin_path`.

use crate::canonical;
use anyhow::Result;
use async_trait::async_trait;
use op_state::{
    ApplyResult, Checkpoint, DiffMetadata, PluginCapabilities, PluginSchema, StateDiff, StatePlugin,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use simd_json::OwnedValue as Value;
use simd_json::prelude::{ValueAsScalar, ValueObjectAccess};
use std::collections::HashMap;

/// Enumeration is restricted to the current sealed OP-DBUS plugin catalog.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetManagedObjectsInput {}

fn canonical_interface() -> String {
    canonical::PLUGIN_INTERFACE.to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetPropertyInput {
    pub plugin_id: String,
    #[serde(default = "canonical_interface")]
    pub interface_name: String,
    pub property_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetAllPropertiesInput {
    pub plugin_id: String,
    #[serde(default = "canonical_interface")]
    pub interface_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SetPropertyInput {
    pub plugin_id: String,
    #[serde(default = "canonical_interface")]
    pub interface_name: String,
    pub property_name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"application_component","ip":[80,920],"pii":[470,530]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"f1cbb6ad558b177b1e254a0165e54eb4de1054e8a8d15e26e20735b084ced5d8","unstructured":"yes"} */ /// A native JSON value checked against the target plugin's sealed field.
    pub value: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct IntrospectInput {
    pub plugin_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PingInput {
    pub plugin_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetMachineIdInput {
    pub plugin_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ManagedPluginObject {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"structural_metadata","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"f1e9ed027b95652478a305c3117cc1f901bd6317e860e082dce0cdcf74d9d9fd","unstructured":"yes"} */ pub plugin_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"structural_metadata","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7d1600ab307c7b48c16f0805efa01d0d5fc9699e656256e46865cf6435bcfb49","unstructured":"yes"} */ pub object_path: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"structural_metadata","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0a242f25fc8ff065eda4005d702842eb1fd31d4cc2db8f62e75e39141f0a16ca","unstructured":"yes"} */ pub interface_name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"code_schema","ip":[20,980],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"fae11fd7d4f9cb2cafc298f4c70874bf954f4044a159336e11d73eca894bec01","unstructured":"yes"} */ pub schema_hash: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"structural_metadata","ip":[70,940],"pii":[350,650]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c7b7683a64f31b4be18bcbaa27cb9924bac6ce22f37a9d7b83332a87cd3cab51","unstructured":"yes"} */ /// Only fields declared by this sealed plugin and present in public SHM.
    pub properties: std::collections::BTreeMap<String, serde_json::Value>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"structural_metadata","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"aec8da61a6a9adb886b1aabd343dcbb0a0a6336994e3e4363396ed1653e60024","unstructured":"no"} */ pub projection_available: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct GetManagedObjectsOutput {
    pub objects: Vec<ManagedPluginObject>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct GetPropertyOutput {
    pub plugin_id: String,
    pub property_name: String,
    pub value: serde_json::Value,
    pub read_only: bool,
    pub schema_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct GetAllPropertiesOutput {
    pub object: ManagedPluginObject,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SetPropertyOutput {
    pub plugin_id: String,
    pub property_name: String,
    pub method: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"application_component","ip":[60,950],"pii":[290,710]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"9b0b96d53f639e92e2a15db68f9670ea1b3316479612ea3af21feee37f9528a6","unstructured":"yes"} */ /// The mapped mutation's actual result; no requested-value echo.
    pub result: serde_json::Value,
    pub event_id: u64,
    pub event_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct IntrospectOutput {
    pub plugin_id: String,
    pub object_path: String,
    pub schema_hash: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"code_schema","ip":[120,880],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"a90e77466c985165092c689495eacfb22868e91035f10d89ba15a070abbbb615","unstructured":"yes"} */ /// Canonical PluginV1 ABI with sealed method/field metadata annotations.
    /// A declared plugin method is invoked through Call, not a new D-Bus member.
    pub xml: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct PingOutput {
    pub plugin_id: String,
    pub object_path: String,
    pub schema_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct GetMachineIdOutput {
    pub plugin_id: String,
    pub machine_id: String,
}

/// FreeDesktop plugin implementation
pub struct FreeDesktopPlugin {
    schema: Option<PluginSchema>,
    dbus_interfaces: HashMap<String, DbusInterface>,
}

/// D-Bus interface definition
#[derive(Debug, Clone)]
pub struct DbusInterface {
    pub name: String,
    pub description: String,
    pub methods: Vec<DbusMethod>,
    pub signals: Vec<DbusSignal>,
    pub properties: Vec<DbusProperty>,
}

/// D-Bus method definition
#[derive(Debug, Clone)]
pub struct DbusMethod {
    pub name: String,
    pub signature: String,
    pub description: String,
}

/// D-Bus signal definition
#[derive(Debug, Clone)]
pub struct DbusSignal {
    pub name: String,
    pub signature: String,
    pub description: String,
}

/// D-Bus property definition
#[derive(Debug, Clone)]
pub struct DbusProperty {
    pub name: String,
    pub property_type: String,
    pub access: PropertyAccess,
    pub description: String,
}

#[derive(Debug, Clone)]
pub enum PropertyAccess {
    Read,
    Write,
    ReadWrite,
}

impl FreeDesktopPlugin {
    /// Create a new FreeDesktop plugin with default configuration
    pub fn new() -> Self {
        let mut plugin = Self {
            schema: None,
            dbus_interfaces: HashMap::new(),
        };

        // Initialize schema from embedded definition
        plugin.initialize_schema();

        // Register standard FreeDesktop interfaces
        plugin.register_standard_interfaces();

        plugin
    }

    /// Initialize the plugin schema
    fn initialize_schema(&mut self) {
        // Static fallback; the plugin owns its contract.
        // For now, we define the schema programmatically following the canonical structure
        self.schema = Some(
            PluginSchema::builder("freedesktop")
                .category("service")
                .version("2.0.0")
                .category("system")
                .description("FreeDesktop operations scoped to sealed OP-DBUS plugin objects")
                .method(
                    super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
GetManagedObjectsInput,
                        GetManagedObjectsOutput,
                    >(
                        "GetManagedObjects",
                        op_state_store::SideEffect::Read,
                        true,
                        "freedesktop.read",
                        "obs.software.freedesktop.managed-objects.get@v1",
                    ),
                )
                .method(
                    super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
GetPropertyInput,
                        GetPropertyOutput,
                    >(
                        "Get",
                        op_state_store::SideEffect::Read,
                        true,
                        "freedesktop.read",
                        "obs.software.freedesktop.property.get@v1",
                    ),
                )
                .method(
                    super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
GetAllPropertiesInput,
                        GetAllPropertiesOutput,
                    >(
                        "GetAll",
                        op_state_store::SideEffect::Read,
                        true,
                        "freedesktop.read",
                        "obs.software.freedesktop.properties.getall@v1",
                    ),
                )
                .method(
                    super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
SetPropertyInput,
                        SetPropertyOutput,
                    >(
                        "Set",
                        op_state_store::SideEffect::Mutation,
                        true,
                        "freedesktop.write",
                        "mut.software.freedesktop.property.set@v1",
                    ),
                )
                .method(
                    super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
IntrospectInput,
                        IntrospectOutput,
                    >(
                        "Introspect",
                        op_state_store::SideEffect::Read,
                        true,
                        "freedesktop.read",
                        "obs.software.freedesktop.introspect@v1",
                    ),
                )
                .method(
                    super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
PingInput,
                        PingOutput,
                    >(
                        "Ping",
                        op_state_store::SideEffect::Read,
                        true,
                        "freedesktop.read",
                        "obs.software.freedesktop.ping@v1",
                    ),
                )
                .method(
                    super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
GetMachineIdInput,
                        GetMachineIdOutput,
                    >(
                        "GetMachineId",
                        op_state_store::SideEffect::Read,
                        true,
                        "freedesktop.read",
                        "obs.software.freedesktop.machine-id.get@v1",
                    ),
                )
                .capability(op_state_store::CapabilityDecl {
                    id: "freedesktop.read".to_string(),
                    description:
                        "Grants: GetManagedObjects, Get, GetAll, Introspect, Ping, GetMachineId."
                            .to_string(),
                })
                .capability(op_state_store::CapabilityDecl {
                    id: "freedesktop.write".to_string(),
                    description: "Admits Set; the target plugin's mapped mutation capability is independently required.".to_string(),
                })
                .build(),
        );
    }

    /// Register standard FreeDesktop D-Bus interfaces
    fn register_standard_interfaces(&mut self) {
        // ObjectManager interface
        self.dbus_interfaces.insert(
            canonical::OBJECT_MANAGER_INTERFACE.to_string(),
            DbusInterface {
                name: canonical::OBJECT_MANAGER_INTERFACE.to_string(),
                description: "Interface for enumerating managed objects".to_string(),
                methods: vec![DbusMethod {
                    name: "GetManagedObjects".to_string(),
                    signature: "a{oa{sa{sv}}}".to_string(),
                    description: "Get all managed objects with their interfaces".to_string(),
                }],
                signals: vec![
                    DbusSignal {
                        name: "InterfacesAdded".to_string(),
                        signature: "oa{sa{sv}}".to_string(),
                        description: "Emitted when interfaces are added".to_string(),
                    },
                    DbusSignal {
                        name: "InterfacesRemoved".to_string(),
                        signature: "oas".to_string(),
                        description: "Emitted when interfaces are removed".to_string(),
                    },
                ],
                properties: vec![],
            },
        );

        // Properties interface
        self.dbus_interfaces.insert(
            canonical::PROPERTIES_INTERFACE.to_string(),
            DbusInterface {
                name: canonical::PROPERTIES_INTERFACE.to_string(),
                description: "Standard D-Bus properties interface".to_string(),
                methods: vec![
                    DbusMethod {
                        name: "Get".to_string(),
                        signature: "v".to_string(),
                        description: "Get a property value".to_string(),
                    },
                    DbusMethod {
                        name: "GetAll".to_string(),
                        signature: "a{sv}".to_string(),
                        description: "Get all properties of an interface".to_string(),
                    },
                    DbusMethod {
                        name: "Set".to_string(),
                        signature: "".to_string(),
                        description: "Set a property value".to_string(),
                    },
                ],
                signals: vec![DbusSignal {
                    name: "PropertiesChanged".to_string(),
                    signature: "sa{sv}as".to_string(),
                    description: "Emitted when properties change".to_string(),
                }],
                properties: vec![],
            },
        );

        // Introspectable interface
        self.dbus_interfaces.insert(
            canonical::INTROSPECTABLE_INTERFACE.to_string(),
            DbusInterface {
                name: canonical::INTROSPECTABLE_INTERFACE.to_string(),
                description: "Standard D-Bus introspection interface".to_string(),
                methods: vec![DbusMethod {
                    name: "Introspect".to_string(),
                    signature: "s".to_string(),
                    description: "Return XML introspection data".to_string(),
                }],
                signals: vec![],
                properties: vec![],
            },
        );

        // Peer interface
        self.dbus_interfaces.insert(
            canonical::PEER_INTERFACE.to_string(),
            DbusInterface {
                name: canonical::PEER_INTERFACE.to_string(),
                description: "Standard D-Bus peer interface".to_string(),
                methods: vec![
                    DbusMethod {
                        name: "Ping".to_string(),
                        signature: "".to_string(),
                        description: "Ping the peer".to_string(),
                    },
                    DbusMethod {
                        name: "GetMachineId".to_string(),
                        signature: "s".to_string(),
                        description: "Get the machine ID".to_string(),
                    },
                ],
                signals: vec![],
                properties: vec![],
            },
        );
    }

    /// Get the canonical D-Bus object path for this plugin
    pub fn dbus_path(&self) -> String {
        canonical::plugin_path("freedesktop")
    }

    /// Get the canonical D-Bus interface name for this plugin
    pub fn dbus_interface(&self) -> String {
        canonical::plugin_interface("freedesktop")
    }

    /// Get a registered D-Bus interface by name
    pub fn get_interface(&self, name: &str) -> Option<&DbusInterface> {
        self.dbus_interfaces.get(name)
    }

    /// Get all registered interfaces
    pub fn all_interfaces(&self) -> &HashMap<String, DbusInterface> {
        &self.dbus_interfaces
    }

    /// Validate that a D-Bus path follows the canonical convention
    pub fn validate_canonical_path(&self, path: &str) -> Result<()> {
        if canonical::is_canonical_plugin_path(path) {
            Ok(())
        } else {
            Err(anyhow::anyhow!(
                "Path '{}' is not in canonical form. Expected prefix: {}",
                path,
                canonical::PLUGIN_BASE_PATH
            ))
        }
    }

    /// Normalize a legacy path to canonical form
    pub fn normalize_path(&self, path: &str) -> Option<String> {
        canonical::normalize_plugin_path(path)
    }
}

impl Default for FreeDesktopPlugin {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl StatePlugin for FreeDesktopPlugin {
    fn name(&self) -> &str {
        "freedesktop"
    }

    fn version(&self) -> &str {
        "2.0.0"
    }

    fn is_available(&self) -> bool {
        true
    }

    fn unavailable_reason(&self) -> String {
        String::new()
    }

    fn schema(&self) -> Option<PluginSchema> {
        self.schema
            .clone()
            .map(|schema| schema.subsidiary(|capability| matches!(capability, "freedesktop.read")))
    }

    async fn calculate_diff(&self, _current: &Value, desired: &Value) -> anyhow::Result<StateDiff> {
        // FreeDesktop plugin is informational - we only check if desired state is valid
        let actions = vec![];

        Ok(StateDiff {
            plugin: self.name().to_string(),
            actions,
            metadata: DiffMetadata {
                timestamp: chrono::Utc::now().timestamp(),
                current_hash: String::new(),
                desired_hash: format!("{:x}", md5::compute(simd_json::to_string(desired)?)),
            },
        })
    }

    async fn apply_state(&self, _diff: &StateDiff) -> anyhow::Result<ApplyResult> {
        // FreeDesktop plugin is primarily informational/structural
        // No actual system changes are made
        Ok(ApplyResult {
            success: true,
            changes_applied: vec!["FreeDesktop configuration is informational only".to_string()],
            errors: vec![],
            checkpoint: None,
        })
    }

    async fn verify_state(&self, desired: &Value) -> anyhow::Result<bool> {
        // Verify the desired state has the correct structure
        let current_name = desired.get("name").and_then(|v| v.as_str());
        Ok(current_name == Some("freedesktop"))
    }

    async fn create_checkpoint(&self) -> anyhow::Result<Checkpoint> {
        Ok(Checkpoint {
            id: format!("freedesktop-{}", chrono::Utc::now().timestamp()),
            plugin: self.name().to_string(),
            timestamp: chrono::Utc::now().timestamp(),
            state_snapshot: simd_json::json!(null),
            backend_checkpoint: None,
        })
    }

    async fn rollback(&self, _checkpoint: &Checkpoint) -> anyhow::Result<()> {
        // FreeDesktop plugin is informational, nothing to rollback
        Ok(())
    }

    fn capabilities(&self) -> PluginCapabilities {
        PluginCapabilities {
            supports_rollback: false,
            supports_checkpoints: true,
            supports_verification: true,
            atomic_operations: true,
        }
    }
}

/// FreeDesktopPlugin configuration
#[derive(Debug, Clone)]
pub struct FreeDesktopConfig {
    pub enable_object_manager: bool,
    pub enable_properties: bool,
    pub enable_introspection: bool,
    pub enable_peer: bool,
}

impl Default for FreeDesktopConfig {
    fn default() -> Self {
        Self {
            enable_object_manager: true,
            enable_properties: true,
            enable_introspection: true,
            enable_peer: true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn property_contract_requires_canonical_target_and_native_json_value() {
        let input: SetPropertyInput = serde_json::from_value(serde_json::json!({
            "plugin_id": "threetched",
            "property_name": "selected_model",
            "value": "model-id"
        }))
        .unwrap();
        assert_eq!(input.interface_name, canonical::PLUGIN_INTERFACE);
        assert_eq!(input.value, serde_json::json!("model-id"));
        assert!(
            serde_json::from_value::<SetPropertyInput>(serde_json::json!({
                "property_name": "selected_model", "value": "model-id"
            }))
            .is_err()
        );
        assert!(
            serde_json::from_value::<SetPropertyInput>(serde_json::json!({
                "plugin_id": "threetched", "property_name": "selected_model",
                "value": "model-id", "destination": "org.external.Service"
            }))
            .is_err()
        );
    }

    #[test]
    fn test_freedesktop_plugin_creation() {
        let plugin = FreeDesktopPlugin::new();
        assert_eq!(plugin.name(), "freedesktop");
        assert_eq!(plugin.version(), "2.0.0");
        assert!(plugin.is_available());
    }

    #[test]
    fn test_canonical_paths() {
        let plugin = FreeDesktopPlugin::new();

        // Verify canonical paths
        assert_eq!(plugin.dbus_path(), "/org/opdbus/v1/plugins/freedesktop");
        assert_eq!(plugin.dbus_interface(), "org.opdbus.v1.PluginV1");
    }

    #[test]
    fn test_registered_interfaces() {
        let plugin = FreeDesktopPlugin::new();

        // Check all standard interfaces are registered
        assert!(
            plugin
                .get_interface(canonical::OBJECT_MANAGER_INTERFACE)
                .is_some()
        );
        assert!(
            plugin
                .get_interface(canonical::PROPERTIES_INTERFACE)
                .is_some()
        );
        assert!(
            plugin
                .get_interface(canonical::INTROSPECTABLE_INTERFACE)
                .is_some()
        );
        assert!(plugin.get_interface(canonical::PEER_INTERFACE).is_some());
    }

    #[test]
    fn test_path_validation() {
        let plugin = FreeDesktopPlugin::new();

        // Valid canonical path
        assert!(
            plugin
                .validate_canonical_path("/org/opdbus/v1/plugins/test")
                .is_ok()
        );

        // Invalid legacy path (missing /org prefix)
        assert!(
            plugin
                .validate_canonical_path("/opdbus/v1/plugins/test")
                .is_err()
        );
    }

    #[test]
    fn test_path_normalization() {
        let plugin = FreeDesktopPlugin::new();

        // Legacy path should be normalized to canonical
        let normalized = plugin.normalize_path("/opdbus/v1/plugins/test");
        assert_eq!(normalized, Some("/org/opdbus/v1/plugins/test".to_string()));

        // Legacy alias also normalizes to canonical
        let canonical = plugin.normalize_path("/org/opdbus/v1/plugin/plugins/test");
        assert_eq!(canonical, Some("/org/opdbus/v1/plugins/test".to_string()));
    }
}

// Self-registration: the plugin registry discovers this via inventory
// (single source of the catalog; no central dispatch list).
inventory::submit! {
    crate::default_registry::PluginReg::new("freedesktop", |_ctx| std::sync::Arc::new(FreeDesktopPlugin::new()))
}

// Source-owned Jev field context. Candidate classifications require review.
inventory::submit! {
    op_blob::field_context::PluginFieldContexts {
        plugin_id: "freedesktop",
        contract_sha256: "5861346aba84fdb0691be153dd771417ad136090dc732c5d3c66936157d81678",
        annotations_json: r####"{
"group#f1cbb6ad558b177b1e254a0165e54eb4de1054e8a8d15e26e20735b084ced5d8":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"application_component","ip":[80,920],"pii":[470,530]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"f1cbb6ad558b177b1e254a0165e54eb4de1054e8a8d15e26e20735b084ced5d8","unstructured":"yes","targets":["method_input:Set#/methods/Set/args/properties/value"]},
"group#f1e9ed027b95652478a305c3117cc1f901bd6317e860e082dce0cdcf74d9d9fd":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"structural_metadata","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"f1e9ed027b95652478a305c3117cc1f901bd6317e860e082dce0cdcf74d9d9fd","unstructured":"yes","targets":["method_result:GetAll#/methods/GetAll/returns/$defs/ManagedPluginObject/properties/plugin_id","method_result:GetManagedObjects#/methods/GetManagedObjects/returns/$defs/ManagedPluginObject/properties/plugin_id"]},
"group#7d1600ab307c7b48c16f0805efa01d0d5fc9699e656256e46865cf6435bcfb49":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"structural_metadata","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7d1600ab307c7b48c16f0805efa01d0d5fc9699e656256e46865cf6435bcfb49","unstructured":"yes","targets":["method_result:GetAll#/methods/GetAll/returns/$defs/ManagedPluginObject/properties/object_path","method_result:GetManagedObjects#/methods/GetManagedObjects/returns/$defs/ManagedPluginObject/properties/object_path"]},
"group#0a242f25fc8ff065eda4005d702842eb1fd31d4cc2db8f62e75e39141f0a16ca":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"structural_metadata","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0a242f25fc8ff065eda4005d702842eb1fd31d4cc2db8f62e75e39141f0a16ca","unstructured":"yes","targets":["method_result:GetAll#/methods/GetAll/returns/$defs/ManagedPluginObject/properties/interface_name","method_result:GetManagedObjects#/methods/GetManagedObjects/returns/$defs/ManagedPluginObject/properties/interface_name"]},
"group#fae11fd7d4f9cb2cafc298f4c70874bf954f4044a159336e11d73eca894bec01":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"code_schema","ip":[20,980],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"fae11fd7d4f9cb2cafc298f4c70874bf954f4044a159336e11d73eca894bec01","unstructured":"yes","targets":["method_result:GetAll#/methods/GetAll/returns/$defs/ManagedPluginObject/properties/schema_hash","method_result:GetManagedObjects#/methods/GetManagedObjects/returns/$defs/ManagedPluginObject/properties/schema_hash"]},
"group#c7b7683a64f31b4be18bcbaa27cb9924bac6ce22f37a9d7b83332a87cd3cab51":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"structural_metadata","ip":[70,940],"pii":[350,650]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c7b7683a64f31b4be18bcbaa27cb9924bac6ce22f37a9d7b83332a87cd3cab51","unstructured":"yes","targets":["method_result:GetAll#/methods/GetAll/returns/$defs/ManagedPluginObject/properties/properties","method_result:GetManagedObjects#/methods/GetManagedObjects/returns/$defs/ManagedPluginObject/properties/properties"]},
"group#aec8da61a6a9adb886b1aabd343dcbb0a0a6336994e3e4363396ed1653e60024":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"structural_metadata","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"aec8da61a6a9adb886b1aabd343dcbb0a0a6336994e3e4363396ed1653e60024","unstructured":"no","targets":["method_result:GetAll#/methods/GetAll/returns/$defs/ManagedPluginObject/properties/projection_available","method_result:GetManagedObjects#/methods/GetManagedObjects/returns/$defs/ManagedPluginObject/properties/projection_available"]},
"group#9b0b96d53f639e92e2a15db68f9670ea1b3316479612ea3af21feee37f9528a6":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"application_component","ip":[60,950],"pii":[290,710]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"9b0b96d53f639e92e2a15db68f9670ea1b3316479612ea3af21feee37f9528a6","unstructured":"yes","targets":["method_result:Set#/methods/Set/returns/properties/result"]},
"group#a90e77466c985165092c689495eacfb22868e91035f10d89ba15a070abbbb615":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"code_schema","ip":[120,880],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"a90e77466c985165092c689495eacfb22868e91035f10d89ba15a070abbbb615","unstructured":"yes","targets":["method_result:Introspect#/methods/Introspect/returns/properties/xml"]},
"group#ac35179bd2b94659d1c58adbbe2be2381356a5848eff82c66fdf8ed61cc9a3e0":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"code_schema","ip":[30,970],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ac35179bd2b94659d1c58adbbe2be2381356a5848eff82c66fdf8ed61cc9a3e0","unstructured":"yes","targets":["method_input:Get#/methods/Get/args"]},
"group#ab9294b2a30859e3c95adddaede22a74671a3bf4997dfd3b511acdefae5373d4":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"code_schema","ip":[30,970],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ab9294b2a30859e3c95adddaede22a74671a3bf4997dfd3b511acdefae5373d4","unstructured":"no","targets":["method_input:Get#/methods/Get/args/additionalProperties"]},
"group#085523c373398f0fa48849b4b8ca71d06cc5b93fde984d92f0972309328dc047":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"structural_metadata","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"085523c373398f0fa48849b4b8ca71d06cc5b93fde984d92f0972309328dc047","unstructured":"yes","targets":["method_input:Get#/methods/Get/args/properties/interface_name"]},
"group#aff62f11c4cd4d5175e24d5597b6ae457e8082212f525f12a9e19ff023ad5c0b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"structural_metadata","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"aff62f11c4cd4d5175e24d5597b6ae457e8082212f525f12a9e19ff023ad5c0b","unstructured":"yes","targets":["method_input:Get#/methods/Get/args/properties/plugin_id"]},
"group#0b8f79ba95795071bbd2990776d1b00020b1633d2a43a705c73350d82e59bb8a":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_157","chunk_sha256":"1299269ea94776efcdfb12941fbc444a687e582262e03760569ec1d192d19217","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":380,"context":"structural_metadata"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"0b8f79ba95795071bbd2990776d1b00020b1633d2a43a705c73350d82e59bb8a","unstructured":"yes","targets":["method_input:Get#/methods/Get/args/properties/property_name"]},
"group#15e5cea66faded5a2c5849cc836e6376338a8ec66d5904f7547a5ca80179c8ec":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"code_schema","ip":[50,960],"pii":[200,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"15e5cea66faded5a2c5849cc836e6376338a8ec66d5904f7547a5ca80179c8ec","unstructured":"yes","targets":["method_result:Get#/methods/Get/returns"]},
"group#9a36e7c610c6842e287917791fbc9e0a5e2f9ccf6039985add6813dba699f006":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"structural_metadata","ip":[20,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9a36e7c610c6842e287917791fbc9e0a5e2f9ccf6039985add6813dba699f006","unstructured":"yes","targets":["method_result:Get#/methods/Get/returns/properties/plugin_id"]},
"group#1d6a8c75ac9c74fe7f95f0fdcd712169cd9d784e970a41f43d193cbba37688e3":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_263","chunk_sha256":"1299269ea94776efcdfb12941fbc444a687e582262e03760569ec1d192d19217","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":540,"context":"structural_metadata"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"1d6a8c75ac9c74fe7f95f0fdcd712169cd9d784e970a41f43d193cbba37688e3","unstructured":"yes","targets":["method_result:Get#/methods/Get/returns/properties/property_name"]},
"group#ce5ca05e759c2d363a11c2bb4064f940dc163730b8f24a6276c021e886f75ebe":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":280,"context":"structural_metadata","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ce5ca05e759c2d363a11c2bb4064f940dc163730b8f24a6276c021e886f75ebe","unstructured":"no","targets":["method_result:Get#/methods/Get/returns/properties/read_only"]},
"group#0c9259a051c9dab7d00031f20fd1035a11f85282d99ef6a2f279e448a391a8af":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"structural_metadata","ip":[30,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"0c9259a051c9dab7d00031f20fd1035a11f85282d99ef6a2f279e448a391a8af","unstructured":"yes","targets":["method_result:Get#/methods/Get/returns/properties/schema_hash"]},
"group#3d152e81c9833222a853837c8e19984960797c4905cae6e2a8cb595f899234fb":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"arbitrary_content","ip":[50,950],"pii":[510,510]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"3d152e81c9833222a853837c8e19984960797c4905cae6e2a8cb595f899234fb","unstructured":"yes","targets":["method_result:Get#/methods/Get/returns/properties/value"]},
"group#96f5be76cebc72b4914765d51073a6c997b0204a8815fb5e18a9dffe63f9eb08":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"code_schema","ip":[20,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"96f5be76cebc72b4914765d51073a6c997b0204a8815fb5e18a9dffe63f9eb08","unstructured":"no","targets":["method_input:GetAll#/methods/GetAll/args"]},
"group#cbdbc05813796efb69db4682780fe7826f853da95f8904c52097598d7615f5d3":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"code_schema","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"cbdbc05813796efb69db4682780fe7826f853da95f8904c52097598d7615f5d3","unstructured":"no","targets":["method_input:GetAll#/methods/GetAll/args/additionalProperties"]},
"group#14d87857923a56497e6964106f531e7d05467e40752d9caebd54872bb79a5689":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"structural_metadata","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"14d87857923a56497e6964106f531e7d05467e40752d9caebd54872bb79a5689","unstructured":"yes","targets":["method_input:GetAll#/methods/GetAll/args/properties/interface_name"]},
"group#c013276ce9d86da1c2a4435f6a6f93266b742c8ba4b9003cb8e1eb662c46292a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"structural_metadata","ip":[20,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"c013276ce9d86da1c2a4435f6a6f93266b742c8ba4b9003cb8e1eb662c46292a","unstructured":"yes","targets":["method_input:GetAll#/methods/GetAll/args/properties/plugin_id"]},
"group#f88441e2f38678362aa94a4c9339c169ab29a2be6ce97445d34f0532306f0507":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"code_schema","ip":[20,980],"pii":[170,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f88441e2f38678362aa94a4c9339c169ab29a2be6ce97445d34f0532306f0507","unstructured":"yes","targets":["method_result:GetAll#/methods/GetAll/returns"]},
"group#8f86fb6ec4f22174e253622b0dd5bcfaafd745351de3209bccd6e5739c6039aa":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"code_schema","ip":[20,980],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8f86fb6ec4f22174e253622b0dd5bcfaafd745351de3209bccd6e5739c6039aa","unstructured":"yes","targets":["method_result:GetAll#/methods/GetAll/returns/$defs/ManagedPluginObject","method_result:GetManagedObjects#/methods/GetManagedObjects/returns/$defs/ManagedPluginObject"]},
"group#eaf5d8701da45bc92269bf77faa528882fa16a21a0cfc38447a9d601454f43c8":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"structural_metadata","ip":[40,960],"pii":[270,730]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"eaf5d8701da45bc92269bf77faa528882fa16a21a0cfc38447a9d601454f43c8","unstructured":"yes","targets":["method_result:GetAll#/methods/GetAll/returns/$defs/ManagedPluginObject/properties/properties/additionalProperties","method_result:GetManagedObjects#/methods/GetManagedObjects/returns/$defs/ManagedPluginObject/properties/properties/additionalProperties"]},
"group#d7a2788dcccd0825547e4dd65c7bf93478d5492760cdd593e97dd3c6c7be2f0b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"structural_metadata","ip":[20,980],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d7a2788dcccd0825547e4dd65c7bf93478d5492760cdd593e97dd3c6c7be2f0b","unstructured":"yes","targets":["method_result:GetAll#/methods/GetAll/returns/properties/object"]},
"group#5cace6e108b60e8886ebd4ffae400eb8d0e1533d257c07963d4a5e918840909b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"code_schema","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5cace6e108b60e8886ebd4ffae400eb8d0e1533d257c07963d4a5e918840909b","unstructured":"no","targets":["method_input:GetMachineId#/methods/GetMachineId/args"]},
"group#5b60e0aed6987930ab1de50993f84215eeac4818f57d8c4b7df7d4b9d0ae6d93":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"code_schema","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5b60e0aed6987930ab1de50993f84215eeac4818f57d8c4b7df7d4b9d0ae6d93","unstructured":"no","targets":["method_input:GetMachineId#/methods/GetMachineId/args/additionalProperties"]},
"group#eec29a014c0a3b3d8d9539f778d5adf62190077439bedefdb41aab167761d575":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"structural_metadata","ip":[20,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"eec29a014c0a3b3d8d9539f778d5adf62190077439bedefdb41aab167761d575","unstructured":"yes","targets":["method_input:GetMachineId#/methods/GetMachineId/args/properties/plugin_id"]},
"group#5928a343f63f3acf582f4b92726dae62d7c611a650703645804bb5d22d8ae49f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"code_schema","ip":[30,980],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5928a343f63f3acf582f4b92726dae62d7c611a650703645804bb5d22d8ae49f","unstructured":"yes","targets":["method_result:GetMachineId#/methods/GetMachineId/returns"]},
"group#f3154d505a3abcc8a1e8a2c9c4f2835f97dbed85861452b3b7c1d858f9feaa52":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_977a3746f2ab4b789b86d8eb_structured-v3_3","chunk_sha256":"4fb32ed32c0a1f46007c8536d3f64cebeec497746be5c7cb1d3f1220ba54641c","source_sha256":"03b5f397d4b970a7ee33c7c1181f0d9384d24de9ee3cff091ce3aae7215f4364","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/ia/ia-4.md","version_id":"ver_977a3746f2ab4b789b86d8eb"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":430,"context":"structural_metadata"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"f3154d505a3abcc8a1e8a2c9c4f2835f97dbed85861452b3b7c1d858f9feaa52","unstructured":"yes","targets":["method_result:GetMachineId#/methods/GetMachineId/returns/properties/machine_id"]},
"group#05897cc89e9fc43e934da8d9d590c4079deb7f6c3dad54af983fa0469b49f9df":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"structural_metadata","ip":[20,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"05897cc89e9fc43e934da8d9d590c4079deb7f6c3dad54af983fa0469b49f9df","unstructured":"yes","targets":["method_result:GetMachineId#/methods/GetMachineId/returns/properties/plugin_id"]},
"group#a89ca9c2c372abcb16fec6fe0818a317bb1514820a824815c1ba0fd9053312c5":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"code_schema","ip":[20,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a89ca9c2c372abcb16fec6fe0818a317bb1514820a824815c1ba0fd9053312c5","unstructured":"no","targets":["method_input:GetManagedObjects#/methods/GetManagedObjects/args"]},
"group#ee5a6a833ff700896968a1243702d9d625cd1fc79d0af47a753413549942c7f1":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"code_schema","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ee5a6a833ff700896968a1243702d9d625cd1fc79d0af47a753413549942c7f1","unstructured":"no","targets":["method_input:GetManagedObjects#/methods/GetManagedObjects/args/additionalProperties"]},
"group#9ac07f97b9da0b290b73cc33dfd615c842f3384a3057e52da7ecdb89e39e8558":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_5110e9346585a29f0d050ece_structured-v3_1","chunk_sha256":"f1572e54bf9256b9751631bb036058f9d861982f9e035412022fa0615cc51cee","source_sha256":"99350de5e6f86864691ff87091a5ef07c0698abc1f5511e026a83c2a1f56b36e","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/docs/reference/third-party-result-schema-IBM-SCC.md","version_id":"ver_5110e9346585a29f0d050ece"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"9ac07f97b9da0b290b73cc33dfd615c842f3384a3057e52da7ecdb89e39e8558","unstructured":"yes","targets":["method_result:GetManagedObjects#/methods/GetManagedObjects/returns"]},
"group#093e1e9171de6813f1cb5271b22de21497dd2c013c3daadc32c9dce76f40c747":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_ffff43f05a7a24624fecd1f3_structured-v3_5","chunk_sha256":"078e22dc8db892a809270d5954396b8d5dd640a01b4c7027f599df3df28e86a7","source_sha256":"ce95b3b3ea8de87c020ad4a91075241f6f863a77afe212ee828009830d6042d1","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_component_schema.json","version_id":"ver_ffff43f05a7a24624fecd1f3"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"093e1e9171de6813f1cb5271b22de21497dd2c013c3daadc32c9dce76f40c747","unstructured":"yes","targets":["method_result:GetManagedObjects#/methods/GetManagedObjects/returns/properties/objects"]},
"group#cff951376773b95d33adddab4c307350b391b556cd21a81b057ff15a0ded4f89":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"code_schema","ip":[50,960],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"cff951376773b95d33adddab4c307350b391b556cd21a81b057ff15a0ded4f89","unstructured":"yes","targets":["method_result:GetManagedObjects#/methods/GetManagedObjects/returns/properties/objects/items"]},
"group#75ffc98d99ac37be3ffaf61baa05870010fd4cf707bc9170d6f3635820dc0000":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"code_schema","ip":[40,970],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"75ffc98d99ac37be3ffaf61baa05870010fd4cf707bc9170d6f3635820dc0000","unstructured":"no","targets":["method_input:Introspect#/methods/Introspect/args"]},
"group#ef3c30220f0e1ab96401b28b31d6960db1fb7010921b68fcfb76272c297685fa":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"code_schema","ip":[20,980],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ef3c30220f0e1ab96401b28b31d6960db1fb7010921b68fcfb76272c297685fa","unstructured":"no","targets":["method_input:Introspect#/methods/Introspect/args/additionalProperties"]},
"group#179ff2198baea6740b4dd6a75c6d813971beffb541ecb58cd9090ec13707130d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"structural_metadata","ip":[20,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"179ff2198baea6740b4dd6a75c6d813971beffb541ecb58cd9090ec13707130d","unstructured":"yes","targets":["method_input:Introspect#/methods/Introspect/args/properties/plugin_id"]},
"group#cc90c5ef5a4aad31c6e8b956d103a5758038176692251f447933b31549e225ce":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"code_schema","ip":[40,970],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"cc90c5ef5a4aad31c6e8b956d103a5758038176692251f447933b31549e225ce","unstructured":"yes","targets":["method_result:Introspect#/methods/Introspect/returns"]},
"group#84928aa2e761ac86993dc863ec01356b544d4eeb834257740ac75d9b7028d20e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"structural_metadata","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"84928aa2e761ac86993dc863ec01356b544d4eeb834257740ac75d9b7028d20e","unstructured":"yes","targets":["method_result:Introspect#/methods/Introspect/returns/properties/object_path"]},
"group#a3aecf022c53c10364452def4ebd55275f953177ccc9615e09d173f9845bdfa7":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"structural_metadata","ip":[20,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a3aecf022c53c10364452def4ebd55275f953177ccc9615e09d173f9845bdfa7","unstructured":"yes","targets":["method_result:Introspect#/methods/Introspect/returns/properties/plugin_id"]},
"group#7e44f154a6cf2ff04587c72dc013669a7fcec8674369b233c9db737a7fe0640b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[50,960],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"7e44f154a6cf2ff04587c72dc013669a7fcec8674369b233c9db737a7fe0640b","unstructured":"yes","targets":["method_result:Introspect#/methods/Introspect/returns/properties/schema_hash"]},
"group#282982029784182b346d949d2456f17b6dc64a532ce495b895fb6f6b3557370a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[20,980],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"282982029784182b346d949d2456f17b6dc64a532ce495b895fb6f6b3557370a","unstructured":"no","targets":["method_input:Ping#/methods/Ping/args"]},
"group#1d66d3b9929f2ed2a85ecf90ee8296990b6dca7040904aaab0e1903ab611c743":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"code_schema","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1d66d3b9929f2ed2a85ecf90ee8296990b6dca7040904aaab0e1903ab611c743","unstructured":"no","targets":["method_input:Ping#/methods/Ping/args/additionalProperties"]},
"group#9aa5c0d5711369a3efb59804cd59c3d34c191cab74137daae0eafc599468b14e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"structural_metadata","ip":[20,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9aa5c0d5711369a3efb59804cd59c3d34c191cab74137daae0eafc599468b14e","unstructured":"yes","targets":["method_input:Ping#/methods/Ping/args/properties/plugin_id"]},
"group#1605506a27c1bd2c7400e9d1b98909131c4fa7884424aeeea1bd37d185b28e73":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"code_schema","ip":[40,960],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1605506a27c1bd2c7400e9d1b98909131c4fa7884424aeeea1bd37d185b28e73","unstructured":"unresolved","targets":["method_result:Ping#/methods/Ping/returns"]},
"group#fb28ce4613517b401a0e6ed10dfa1be3c13fab3d608787cfc18468191480290f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"structural_metadata","ip":[40,970],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fb28ce4613517b401a0e6ed10dfa1be3c13fab3d608787cfc18468191480290f","unstructured":"yes","targets":["method_result:Ping#/methods/Ping/returns/properties/object_path"]},
"group#b608ce847982fa661fdbc2c3753347b5c1a7b71949e488477870d0381910f2c8":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"structural_metadata","ip":[20,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b608ce847982fa661fdbc2c3753347b5c1a7b71949e488477870d0381910f2c8","unstructured":"yes","targets":["method_result:Ping#/methods/Ping/returns/properties/plugin_id"]},
"group#69365c8e5b00f977346f05aaff22c085627a74ccb4ad0178dd87222066da4170":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"structural_metadata","ip":[30,980],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"69365c8e5b00f977346f05aaff22c085627a74ccb4ad0178dd87222066da4170","unstructured":"yes","targets":["method_result:Ping#/methods/Ping/returns/properties/schema_hash"]},
"group#a3a0c5a1708e52c7f745cff92b31370b425d45fe99f8016e95f430c93cf2aef6":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"code_schema","ip":[40,970],"pii":[170,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a3a0c5a1708e52c7f745cff92b31370b425d45fe99f8016e95f430c93cf2aef6","unstructured":"yes","targets":["method_input:Set#/methods/Set/args"]},
"group#49d4382c0b5734b35a83dfd3d17c03513ecf43aa116cd800186f7a2789d55ab6":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"code_schema","ip":[50,950],"pii":[180,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"49d4382c0b5734b35a83dfd3d17c03513ecf43aa116cd800186f7a2789d55ab6","unstructured":"no","targets":["method_input:Set#/methods/Set/args/additionalProperties"]},
"group#62f8b7927c95e03125bc545dd7705c84996195d3be8adb929d4029a462b8d56d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"code_schema","ip":[20,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"62f8b7927c95e03125bc545dd7705c84996195d3be8adb929d4029a462b8d56d","unstructured":"yes","targets":["method_input:Set#/methods/Set/args/properties/interface_name"]},
"group#a0948b55908d139ff9b0e37d18205c9ae7bb003a6f6e0a86248a29bf9ddc01a9":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"code_schema","ip":[20,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a0948b55908d139ff9b0e37d18205c9ae7bb003a6f6e0a86248a29bf9ddc01a9","unstructured":"yes","targets":["method_input:Set#/methods/Set/args/properties/plugin_id"]},
"group#d75f42c39ea24b4e8beb3fa2ea5c62149893712981d635ece16d099d8a854b72":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"code_schema","ip":[20,980],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d75f42c39ea24b4e8beb3fa2ea5c62149893712981d635ece16d099d8a854b72","unstructured":"yes","targets":["method_input:Set#/methods/Set/args/properties/property_name"]},
"group#f8534b76219293b4fbecc6a3be8993423c729b11abf1306c5912b85942bca3b9":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"structural_metadata","ip":[40,960],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f8534b76219293b4fbecc6a3be8993423c729b11abf1306c5912b85942bca3b9","unstructured":"yes","targets":["method_result:Set#/methods/Set/returns"]},
"group#cee1e46669b05f0f6428c89c369fc2e98793545c65822b95bb05e50e039ada57":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"workflow_operation","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"cee1e46669b05f0f6428c89c369fc2e98793545c65822b95bb05e50e039ada57","unstructured":"yes","targets":["method_result:Set#/methods/Set/returns/properties/event_hash"]},
"group#40013828f769c6d7e23b72f4aa216854d2be2ba153e472a615b775a9f17c3926":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"workflow_operation","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"40013828f769c6d7e23b72f4aa216854d2be2ba153e472a615b775a9f17c3926","unstructured":"no","targets":["method_result:Set#/methods/Set/returns/properties/event_id"]},
"group#6bce853f89969d21e3a4f21b5c95663b49dce16aaa347f5b7fb002762333b58f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"workflow_operation","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"6bce853f89969d21e3a4f21b5c95663b49dce16aaa347f5b7fb002762333b58f","unstructured":"yes","targets":["method_result:Set#/methods/Set/returns/properties/method"]},
"group#c6cd5fbfd9db3006839df56fd2c80e4fd95c10c707faea3848879179994f3941":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"structural_metadata","ip":[20,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c6cd5fbfd9db3006839df56fd2c80e4fd95c10c707faea3848879179994f3941","unstructured":"yes","targets":["method_result:Set#/methods/Set/returns/properties/plugin_id"]},
"group#667815f605660b6f8c4a4523758421ee5117c8a60a020a28c42ad1730542f5e4":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"code_schema","ip":[20,980],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"667815f605660b6f8c4a4523758421ee5117c8a60a020a28c42ad1730542f5e4","unstructured":"yes","targets":["method_result:Set#/methods/Set/returns/properties/property_name"]}
}"####,
    }
}
// End source-owned Jev field context.
