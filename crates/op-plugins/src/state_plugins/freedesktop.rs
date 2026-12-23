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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"46a4a6596c70cf6d1594cf23a2aca615a05eba85035b2f9a72458691926ab1b9","unstructured":"yes"} */ /// A native JSON value checked against the target plugin's sealed field.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"66f6e0ed40d47e80e78292a0d6eb0cecb83ca9b41298efab255391e3a07831f0","unstructured":"yes"} */ pub plugin_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a8449cc31f2079fd8b9cc1fe9a033ed2f23671df950036d2ea84d6694b8c693a","unstructured":"yes"} */ pub object_path: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"641dca8e2075917649a135f2d96e746974390e25077c7e7626c1d6b9028e3334","unstructured":"yes"} */ pub interface_name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"4730cbd11bbca55cc28d8a61c5a959a8ce9f0a07560469849305537b16ff6e53","unstructured":"yes"} */ pub schema_hash: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1c469ec3f290ece81dbd47cb0297a9838a65f91bc1613fae23be0c4d2028487e","unstructured":"yes"} */ /// Only fields declared by this sealed plugin and present in public SHM.
    pub properties: std::collections::BTreeMap<String, serde_json::Value>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"00bc20ec07dea090631fcfc04abf23060aed75cca6a35801f54267a8f68bb893","unstructured":"no"} */ pub projection_available: bool,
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"19e5f1ef20e328b08d7006264ffdb0f3f04904f47798ed732141999949ef2405","unstructured":"yes"} */ /// The mapped mutation's actual result; no requested-value echo.
    pub result: serde_json::Value,
    pub event_id: u64,
    pub event_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct IntrospectOutput {
    pub plugin_id: String,
    pub object_path: String,
    pub schema_hash: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"cd8f2faa03c8272e887df51f734f8a59c16e0983fb110cbcc3b2abe003542f66","unstructured":"yes"} */ /// Canonical PluginV1 ABI with sealed method/field metadata annotations.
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
"group#46a4a6596c70cf6d1594cf23a2aca615a05eba85035b2f9a72458691926ab1b9":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"46a4a6596c70cf6d1594cf23a2aca615a05eba85035b2f9a72458691926ab1b9","unstructured":"yes","targets":["method_input:Set#/methods/Set/args/properties/value"]},
"group#66f6e0ed40d47e80e78292a0d6eb0cecb83ca9b41298efab255391e3a07831f0":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"66f6e0ed40d47e80e78292a0d6eb0cecb83ca9b41298efab255391e3a07831f0","unstructured":"yes","targets":["method_result:GetAll#/methods/GetAll/returns/$defs/ManagedPluginObject/properties/plugin_id","method_result:GetManagedObjects#/methods/GetManagedObjects/returns/$defs/ManagedPluginObject/properties/plugin_id"]},
"group#a8449cc31f2079fd8b9cc1fe9a033ed2f23671df950036d2ea84d6694b8c693a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a8449cc31f2079fd8b9cc1fe9a033ed2f23671df950036d2ea84d6694b8c693a","unstructured":"yes","targets":["method_result:GetAll#/methods/GetAll/returns/$defs/ManagedPluginObject/properties/object_path","method_result:GetManagedObjects#/methods/GetManagedObjects/returns/$defs/ManagedPluginObject/properties/object_path"]},
"group#641dca8e2075917649a135f2d96e746974390e25077c7e7626c1d6b9028e3334":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"641dca8e2075917649a135f2d96e746974390e25077c7e7626c1d6b9028e3334","unstructured":"yes","targets":["method_result:GetAll#/methods/GetAll/returns/$defs/ManagedPluginObject/properties/interface_name","method_result:GetManagedObjects#/methods/GetManagedObjects/returns/$defs/ManagedPluginObject/properties/interface_name"]},
"group#4730cbd11bbca55cc28d8a61c5a959a8ce9f0a07560469849305537b16ff6e53":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"4730cbd11bbca55cc28d8a61c5a959a8ce9f0a07560469849305537b16ff6e53","unstructured":"yes","targets":["method_result:GetAll#/methods/GetAll/returns/$defs/ManagedPluginObject/properties/schema_hash","method_result:GetManagedObjects#/methods/GetManagedObjects/returns/$defs/ManagedPluginObject/properties/schema_hash"]},
"group#1c469ec3f290ece81dbd47cb0297a9838a65f91bc1613fae23be0c4d2028487e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1c469ec3f290ece81dbd47cb0297a9838a65f91bc1613fae23be0c4d2028487e","unstructured":"yes","targets":["method_result:GetAll#/methods/GetAll/returns/$defs/ManagedPluginObject/properties/properties","method_result:GetManagedObjects#/methods/GetManagedObjects/returns/$defs/ManagedPluginObject/properties/properties"]},
"group#00bc20ec07dea090631fcfc04abf23060aed75cca6a35801f54267a8f68bb893":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"00bc20ec07dea090631fcfc04abf23060aed75cca6a35801f54267a8f68bb893","unstructured":"no","targets":["method_result:GetAll#/methods/GetAll/returns/$defs/ManagedPluginObject/properties/projection_available","method_result:GetManagedObjects#/methods/GetManagedObjects/returns/$defs/ManagedPluginObject/properties/projection_available"]},
"group#19e5f1ef20e328b08d7006264ffdb0f3f04904f47798ed732141999949ef2405":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"19e5f1ef20e328b08d7006264ffdb0f3f04904f47798ed732141999949ef2405","unstructured":"yes","targets":["method_result:Set#/methods/Set/returns/properties/result"]},
"group#cd8f2faa03c8272e887df51f734f8a59c16e0983fb110cbcc3b2abe003542f66":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"cd8f2faa03c8272e887df51f734f8a59c16e0983fb110cbcc3b2abe003542f66","unstructured":"yes","targets":["method_result:Introspect#/methods/Introspect/returns/properties/xml"]},
"group#c492ab1d2d74fb1fef33c733bd533b42c87e863efcedb88035c859ad7a8896a8":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c492ab1d2d74fb1fef33c733bd533b42c87e863efcedb88035c859ad7a8896a8","unstructured":"yes","targets":["method_input:Get#/methods/Get/args"]},
"group#f8f732cc3ca64d4d29b36a0dd4f3a713826e97a518e241e0092ff049fd58da9d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f8f732cc3ca64d4d29b36a0dd4f3a713826e97a518e241e0092ff049fd58da9d","unstructured":"no","targets":["method_input:Get#/methods/Get/args/additionalProperties"]},
"group#e392ace705757010b997e839a31a18e0305be5b8dd9b3402a8232630986bad73":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e392ace705757010b997e839a31a18e0305be5b8dd9b3402a8232630986bad73","unstructured":"yes","targets":["method_input:Get#/methods/Get/args/properties/interface_name"]},
"group#85174e3f7576cf9becf1e0b30a1f6716619751d2ed00142ae8ff5730dd6fa46c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"85174e3f7576cf9becf1e0b30a1f6716619751d2ed00142ae8ff5730dd6fa46c","unstructured":"yes","targets":["method_input:Get#/methods/Get/args/properties/plugin_id"]},
"group#bea9f8cbdca49d5a25614656ccf05eff4fba01c807c5956a8298a1bf7479df07":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_157","chunk_sha256":"1299269ea94776efcdfb12941fbc444a687e582262e03760569ec1d192d19217","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"bea9f8cbdca49d5a25614656ccf05eff4fba01c807c5956a8298a1bf7479df07","unstructured":"yes","targets":["method_input:Get#/methods/Get/args/properties/property_name"]},
"group#3df1f4ec0fe95acd5ab2e2df923098634d86b6de69d7ff12084e67c3a71f2382":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3df1f4ec0fe95acd5ab2e2df923098634d86b6de69d7ff12084e67c3a71f2382","unstructured":"yes","targets":["method_result:Get#/methods/Get/returns"]},
"group#aaf7e67154c3646c46a994bd9a28467f6f2fbb460119335375cadcdf619be525":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"aaf7e67154c3646c46a994bd9a28467f6f2fbb460119335375cadcdf619be525","unstructured":"yes","targets":["method_result:Get#/methods/Get/returns/properties/plugin_id"]},
"group#3d8a0cbc9bc21bb2414fb631e29ff87b0ac1bc555c0a94e9efe702781214a18d":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_263","chunk_sha256":"1299269ea94776efcdfb12941fbc444a687e582262e03760569ec1d192d19217","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"3d8a0cbc9bc21bb2414fb631e29ff87b0ac1bc555c0a94e9efe702781214a18d","unstructured":"yes","targets":["method_result:Get#/methods/Get/returns/properties/property_name"]},
"group#ca3e8fa124ad54e7a2c100065c5d3f3d7b463762603230777009fe2e811e3778":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ca3e8fa124ad54e7a2c100065c5d3f3d7b463762603230777009fe2e811e3778","unstructured":"no","targets":["method_result:Get#/methods/Get/returns/properties/read_only"]},
"group#501a7efe56e7b87b31b17c125950a32ddd781021da0130fd39e29be2dbab6f40":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"501a7efe56e7b87b31b17c125950a32ddd781021da0130fd39e29be2dbab6f40","unstructured":"yes","targets":["method_result:Get#/methods/Get/returns/properties/schema_hash"]},
"group#6957424415f908062797a9f2c179c8971ecf66ebf9daba8a49fcb321ca43a018":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"6957424415f908062797a9f2c179c8971ecf66ebf9daba8a49fcb321ca43a018","unstructured":"yes","targets":["method_result:Get#/methods/Get/returns/properties/value"]},
"group#e6a8f8cd862de8c2aa026034ff082ab26ac450426529d5e72c3d22c523f7a245":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e6a8f8cd862de8c2aa026034ff082ab26ac450426529d5e72c3d22c523f7a245","unstructured":"no","targets":["method_input:GetAll#/methods/GetAll/args"]},
"group#acbec8dfcc3c72a8e384032fb93c8c678f8c78bc1c73f6a7ddce674f24ac889d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"acbec8dfcc3c72a8e384032fb93c8c678f8c78bc1c73f6a7ddce674f24ac889d","unstructured":"no","targets":["method_input:GetAll#/methods/GetAll/args/additionalProperties"]},
"group#e88c34bbd5e08bfd6048cc110051eb0adc2c5861f8216cf6897aec28d5ee69a1":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e88c34bbd5e08bfd6048cc110051eb0adc2c5861f8216cf6897aec28d5ee69a1","unstructured":"yes","targets":["method_input:GetAll#/methods/GetAll/args/properties/interface_name"]},
"group#d579ffb2eb7f887ee503df05715a3874ef8139ef3de31a9b045e1fe34ca973d3":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"d579ffb2eb7f887ee503df05715a3874ef8139ef3de31a9b045e1fe34ca973d3","unstructured":"yes","targets":["method_input:GetAll#/methods/GetAll/args/properties/plugin_id"]},
"group#1427c436e757a179f863980ba4b9ef2fa42e8b400daea7a6faf9b330b214597e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1427c436e757a179f863980ba4b9ef2fa42e8b400daea7a6faf9b330b214597e","unstructured":"yes","targets":["method_result:GetAll#/methods/GetAll/returns"]},
"group#96070e49c6debab826889b9f0d92a5ef538a82cc1dd94fddefc44aa4e66b4168":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"96070e49c6debab826889b9f0d92a5ef538a82cc1dd94fddefc44aa4e66b4168","unstructured":"yes","targets":["method_result:GetAll#/methods/GetAll/returns/$defs/ManagedPluginObject","method_result:GetManagedObjects#/methods/GetManagedObjects/returns/$defs/ManagedPluginObject"]},
"group#cf94574c7f3a6f954a6f558dc8e9e83602c8c049b48c58dcb2c50b02bc3a7de6":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cf94574c7f3a6f954a6f558dc8e9e83602c8c049b48c58dcb2c50b02bc3a7de6","unstructured":"yes","targets":["method_result:GetAll#/methods/GetAll/returns/$defs/ManagedPluginObject/properties/properties/additionalProperties","method_result:GetManagedObjects#/methods/GetManagedObjects/returns/$defs/ManagedPluginObject/properties/properties/additionalProperties"]},
"group#f6a22aba73c00618937488fedba395206622ecb8b0e9ad57bc059d01d60d3e3b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f6a22aba73c00618937488fedba395206622ecb8b0e9ad57bc059d01d60d3e3b","unstructured":"yes","targets":["method_result:GetAll#/methods/GetAll/returns/properties/object"]},
"group#6ad60eca1d51edf1a86ce31449e7f6ca4e6af216ce0606ce97211eb4071c0516":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6ad60eca1d51edf1a86ce31449e7f6ca4e6af216ce0606ce97211eb4071c0516","unstructured":"no","targets":["method_input:GetMachineId#/methods/GetMachineId/args"]},
"group#e20dbad725fbcf25f383639e9cf0b34250e80b118ee4fa5276a47d664eadf8f9":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e20dbad725fbcf25f383639e9cf0b34250e80b118ee4fa5276a47d664eadf8f9","unstructured":"no","targets":["method_input:GetMachineId#/methods/GetMachineId/args/additionalProperties"]},
"group#41362d0ebe1f9a43b20ac2dfa575b75387baa81339bb60089749a0328e5368aa":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"41362d0ebe1f9a43b20ac2dfa575b75387baa81339bb60089749a0328e5368aa","unstructured":"yes","targets":["method_input:GetMachineId#/methods/GetMachineId/args/properties/plugin_id"]},
"group#5c2119471b51f1c81fef352eecc23df35584494b02c1f59842f12493503ec7fe":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5c2119471b51f1c81fef352eecc23df35584494b02c1f59842f12493503ec7fe","unstructured":"yes","targets":["method_result:GetMachineId#/methods/GetMachineId/returns"]},
"group#9d4206eb0a7604acf6ce29ccec73a6b82abebea0ec3d7fd3ef124cf0b779eb47":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_977a3746f2ab4b789b86d8eb_structured-v3_3","chunk_sha256":"4fb32ed32c0a1f46007c8536d3f64cebeec497746be5c7cb1d3f1220ba54641c","source_sha256":"03b5f397d4b970a7ee33c7c1181f0d9384d24de9ee3cff091ce3aae7215f4364","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/ia/ia-4.md","version_id":"ver_977a3746f2ab4b789b86d8eb"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"9d4206eb0a7604acf6ce29ccec73a6b82abebea0ec3d7fd3ef124cf0b779eb47","unstructured":"yes","targets":["method_result:GetMachineId#/methods/GetMachineId/returns/properties/machine_id"]},
"group#1e445d561ff419469d45898583c0fd82ce3559678c3609539db75f30ef5fcf2b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1e445d561ff419469d45898583c0fd82ce3559678c3609539db75f30ef5fcf2b","unstructured":"yes","targets":["method_result:GetMachineId#/methods/GetMachineId/returns/properties/plugin_id"]},
"group#f99113b5548fc3d841c70e71a63224aca770ed496236c60805844de65ef9b0ab":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f99113b5548fc3d841c70e71a63224aca770ed496236c60805844de65ef9b0ab","unstructured":"no","targets":["method_input:GetManagedObjects#/methods/GetManagedObjects/args"]},
"group#138aaa66fc7297b8b76bb32b242aadbce1aaaf06b50ca4089a59bce0b62a1fd3":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"138aaa66fc7297b8b76bb32b242aadbce1aaaf06b50ca4089a59bce0b62a1fd3","unstructured":"no","targets":["method_input:GetManagedObjects#/methods/GetManagedObjects/args/additionalProperties"]},
"group#9ac07f97b9da0b290b73cc33dfd615c842f3384a3057e52da7ecdb89e39e8558":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_5110e9346585a29f0d050ece_structured-v3_1","chunk_sha256":"f1572e54bf9256b9751631bb036058f9d861982f9e035412022fa0615cc51cee","source_sha256":"99350de5e6f86864691ff87091a5ef07c0698abc1f5511e026a83c2a1f56b36e","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/docs/reference/third-party-result-schema-IBM-SCC.md","version_id":"ver_5110e9346585a29f0d050ece"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"9ac07f97b9da0b290b73cc33dfd615c842f3384a3057e52da7ecdb89e39e8558","unstructured":"yes","targets":["method_result:GetManagedObjects#/methods/GetManagedObjects/returns"]},
"group#093e1e9171de6813f1cb5271b22de21497dd2c013c3daadc32c9dce76f40c747":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_ffff43f05a7a24624fecd1f3_structured-v3_5","chunk_sha256":"078e22dc8db892a809270d5954396b8d5dd640a01b4c7027f599df3df28e86a7","source_sha256":"ce95b3b3ea8de87c020ad4a91075241f6f863a77afe212ee828009830d6042d1","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_component_schema.json","version_id":"ver_ffff43f05a7a24624fecd1f3"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"093e1e9171de6813f1cb5271b22de21497dd2c013c3daadc32c9dce76f40c747","unstructured":"yes","targets":["method_result:GetManagedObjects#/methods/GetManagedObjects/returns/properties/objects"]},
"group#3d6ffe6532055a79c88d356f2235f193a487cb2062abf801a10f705edee1c6c1":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3d6ffe6532055a79c88d356f2235f193a487cb2062abf801a10f705edee1c6c1","unstructured":"yes","targets":["method_result:GetManagedObjects#/methods/GetManagedObjects/returns/properties/objects/items"]},
"group#e6e4fc4ac6aa93abc58898b846cccf54cb27838cdcddb313d52b94e64e3faa99":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e6e4fc4ac6aa93abc58898b846cccf54cb27838cdcddb313d52b94e64e3faa99","unstructured":"no","targets":["method_input:Introspect#/methods/Introspect/args"]},
"group#ab0d54f119db37f6bcbf421c51a721be8ab817e86a8167d1d67805669b35b4b6":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ab0d54f119db37f6bcbf421c51a721be8ab817e86a8167d1d67805669b35b4b6","unstructured":"no","targets":["method_input:Introspect#/methods/Introspect/args/additionalProperties"]},
"group#48f8e16ac71113bd240d4b9387556e0bfad30473fd2175521ba27669f117ffa7":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"48f8e16ac71113bd240d4b9387556e0bfad30473fd2175521ba27669f117ffa7","unstructured":"yes","targets":["method_input:Introspect#/methods/Introspect/args/properties/plugin_id"]},
"group#1d57c879b10dee72c43101e0bffe4b64f89a64108222811754314c984b548f96":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1d57c879b10dee72c43101e0bffe4b64f89a64108222811754314c984b548f96","unstructured":"yes","targets":["method_result:Introspect#/methods/Introspect/returns"]},
"group#e78a94cdb0962a5a7bb99737c2106409faa576ded049c4c668dcebde743fa5b9":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e78a94cdb0962a5a7bb99737c2106409faa576ded049c4c668dcebde743fa5b9","unstructured":"yes","targets":["method_result:Introspect#/methods/Introspect/returns/properties/object_path"]},
"group#62e90fdb4d7f09870cec92055471317ebdac46d44a29ccc27f49c50ccf84e3cd":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"62e90fdb4d7f09870cec92055471317ebdac46d44a29ccc27f49c50ccf84e3cd","unstructured":"yes","targets":["method_result:Introspect#/methods/Introspect/returns/properties/plugin_id"]},
"group#ec8cf291463df7538ca5b3411e04b946f90c36ab250d87638c752336ab9cb616":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"ec8cf291463df7538ca5b3411e04b946f90c36ab250d87638c752336ab9cb616","unstructured":"yes","targets":["method_result:Introspect#/methods/Introspect/returns/properties/schema_hash"]},
"group#03dce289fdb1a4506606c7a33acaa94f3b6a2beb8a32eeadf9d2fd65696bd86b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"03dce289fdb1a4506606c7a33acaa94f3b6a2beb8a32eeadf9d2fd65696bd86b","unstructured":"no","targets":["method_input:Ping#/methods/Ping/args"]},
"group#f1767c9e0de5b3cdddfea057b494d3d494eef32840bebf7bd1b29fa139b95332":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f1767c9e0de5b3cdddfea057b494d3d494eef32840bebf7bd1b29fa139b95332","unstructured":"no","targets":["method_input:Ping#/methods/Ping/args/additionalProperties"]},
"group#76ede581ea6b3b341c171442e00e0d92c5892d3b2b80b6511336f1e6b9d16756":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"76ede581ea6b3b341c171442e00e0d92c5892d3b2b80b6511336f1e6b9d16756","unstructured":"yes","targets":["method_input:Ping#/methods/Ping/args/properties/plugin_id"]},
"group#330bc4eb8b76cbf48fc7369c25835008946da1b70540eaec06033a32e64dcba7":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"330bc4eb8b76cbf48fc7369c25835008946da1b70540eaec06033a32e64dcba7","unstructured":"unresolved","targets":["method_result:Ping#/methods/Ping/returns"]},
"group#39620f06c1d8be4492dfdc5716d66d90bfd2828e83e227e08791d0651c513523":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"39620f06c1d8be4492dfdc5716d66d90bfd2828e83e227e08791d0651c513523","unstructured":"yes","targets":["method_result:Ping#/methods/Ping/returns/properties/object_path"]},
"group#3435698a315eb4df312a756eef266a9e1fe42794448e2acb1623547c2ecc954f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3435698a315eb4df312a756eef266a9e1fe42794448e2acb1623547c2ecc954f","unstructured":"yes","targets":["method_result:Ping#/methods/Ping/returns/properties/plugin_id"]},
"group#b2b6087ded6e99da8140849651c441a43114e0baffce373d98db0e21e6da504a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"b2b6087ded6e99da8140849651c441a43114e0baffce373d98db0e21e6da504a","unstructured":"yes","targets":["method_result:Ping#/methods/Ping/returns/properties/schema_hash"]},
"group#161fd30d26c182f1a3c40d773826b63bbe174b4e51e29ecff1bf3dea6d0f6e63":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"161fd30d26c182f1a3c40d773826b63bbe174b4e51e29ecff1bf3dea6d0f6e63","unstructured":"yes","targets":["method_input:Set#/methods/Set/args"]},
"group#8374a7b1b1dabf8e086bc3d7c69ffd2de8921203630d7f59a43a798621f2b819":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8374a7b1b1dabf8e086bc3d7c69ffd2de8921203630d7f59a43a798621f2b819","unstructured":"no","targets":["method_input:Set#/methods/Set/args/additionalProperties"]},
"group#407c09556944303a21329d19205c056b6993cd318041ee61f396f4d5b2aa2334":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"407c09556944303a21329d19205c056b6993cd318041ee61f396f4d5b2aa2334","unstructured":"yes","targets":["method_input:Set#/methods/Set/args/properties/interface_name"]},
"group#21303c829c7084a1d91e195fff43820f9ee66204c621a4e133974094cfa53ed0":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"21303c829c7084a1d91e195fff43820f9ee66204c621a4e133974094cfa53ed0","unstructured":"yes","targets":["method_input:Set#/methods/Set/args/properties/plugin_id"]},
"group#0fed2a225220f18766afc0b38f311f96f965c8a0a291841de3489a466b39f511":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0fed2a225220f18766afc0b38f311f96f965c8a0a291841de3489a466b39f511","unstructured":"yes","targets":["method_input:Set#/methods/Set/args/properties/property_name"]},
"group#54e4af0c151b8e48b4fcd6edd722f90f183564bc26492ab94ff78a8bf41bebe1":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"54e4af0c151b8e48b4fcd6edd722f90f183564bc26492ab94ff78a8bf41bebe1","unstructured":"yes","targets":["method_result:Set#/methods/Set/returns"]},
"group#44e2ee07ae96cca841ba4eda9dc89879377fec585bbdcdfd5512c6680c2538ea":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"44e2ee07ae96cca841ba4eda9dc89879377fec585bbdcdfd5512c6680c2538ea","unstructured":"yes","targets":["method_result:Set#/methods/Set/returns/properties/event_hash"]},
"group#7a1723e4e74a2d75e1acf2dddec653c33ce49cb5e8a773a421be661af3a021e0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"7a1723e4e74a2d75e1acf2dddec653c33ce49cb5e8a773a421be661af3a021e0","unstructured":"no","targets":["method_result:Set#/methods/Set/returns/properties/event_id"]},
"group#52f9983a854a5cc37d2e1b1068f2620d3d78b8e303ced6b0c179a3cbea6af7d0":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"52f9983a854a5cc37d2e1b1068f2620d3d78b8e303ced6b0c179a3cbea6af7d0","unstructured":"yes","targets":["method_result:Set#/methods/Set/returns/properties/method"]},
"group#8ede0a7f26c4a456fb7028b8d2c306844af70cd1bd6f8e63b46b62a158132c28":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8ede0a7f26c4a456fb7028b8d2c306844af70cd1bd6f8e63b46b62a158132c28","unstructured":"yes","targets":["method_result:Set#/methods/Set/returns/properties/plugin_id"]},
"group#62ac38e2d2355c6277081a5f338bb1139d05bd265aa6593796e0c48a54415cd9":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"62ac38e2d2355c6277081a5f338bb1139d05bd265aa6593796e0c48a54415cd9","unstructured":"yes","targets":["method_result:Set#/methods/Set/returns/properties/property_name"]}
}"####,
    }
}
// End source-owned Jev field context.
