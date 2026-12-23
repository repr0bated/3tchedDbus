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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"application_component","ip":[80,920],"pii":[470,530]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"f965c4c2d7e0f32389726058e807da8a5c71627a9312f601ab691fb2eeeb1751","st":[6,900,3],"unstructured":"yes","semantic_type_hint":"content_payload"} */ /// A native JSON value checked against the target plugin's sealed field.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"structural_metadata","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"74bef02df98e8b1693f8e01d7e037beb3459ba796c3e2a69c0855a38a74a35e5","st":[57,930,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub plugin_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"structural_metadata","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"00b5dbe9655a904877a8da11fb4662090d92a80dbe8383a7d2284e774b574534","st":[57,810,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub object_path: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"structural_metadata","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7dd61cd4d9e4b6da59c26bad241b7f61e40c7763143071a35b8192b496bcd6dd","st":[57,470,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub interface_name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"code_schema","ip":[20,980],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"83cf0105c391cd8e0e5bcdee8d19d4fb601f30c62b9cb964ef02ee76d474f411","st":[26,1000,3],"unstructured":"yes","semantic_type_hint":"hash_digest"} */ pub schema_hash: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"structural_metadata","ip":[70,940],"pii":[350,650]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1668542731a1893fb7e132e0b7dbe9953256fa9ecb13ac82703105c9ca5ae7c9","st":[35,750,3],"unstructured":"yes","semantic_type_hint":"map"} */ /// Only fields declared by this sealed plugin and present in public SHM.
    pub properties: std::collections::BTreeMap<String, serde_json::Value>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"structural_metadata","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c459e96980f63f91062466fcd2ae874cf1c46cc7e70b54d913be3051b0c216bd","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ pub projection_available: bool,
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"application_component","ip":[60,950],"pii":[290,710]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"41c6240f7d62ea4c7e1ed04bb4b9b17e0f8c505343159b4cf5cee00ba3a649e3","st":[6,730,3],"unstructured":"yes","semantic_type_hint":"content_payload"} */ /// The mapped mutation's actual result; no requested-value echo.
    pub result: serde_json::Value,
    pub event_id: u64,
    pub event_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct IntrospectOutput {
    pub plugin_id: String,
    pub object_path: String,
    pub schema_hash: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"code_schema","ip":[120,880],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"9346ce5be2a015b4197fdd8801790f9d5747072811ffbf64c330345a77ccb928","st":[15,640,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Canonical PluginV1 ABI with sealed method/field metadata annotations.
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
"group#f965c4c2d7e0f32389726058e807da8a5c71627a9312f601ab691fb2eeeb1751":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"application_component","ip":[80,920],"pii":[470,530]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"f965c4c2d7e0f32389726058e807da8a5c71627a9312f601ab691fb2eeeb1751","st":[6,900,3],"unstructured":"yes","targets":["method_input:Set#/methods/Set/args/properties/value"]},
"group#74bef02df98e8b1693f8e01d7e037beb3459ba796c3e2a69c0855a38a74a35e5":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"structural_metadata","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"74bef02df98e8b1693f8e01d7e037beb3459ba796c3e2a69c0855a38a74a35e5","st":[57,930,3],"unstructured":"yes","targets":["method_result:GetAll#/methods/GetAll/returns/$defs/ManagedPluginObject/properties/plugin_id","method_result:GetManagedObjects#/methods/GetManagedObjects/returns/$defs/ManagedPluginObject/properties/plugin_id"]},
"group#00b5dbe9655a904877a8da11fb4662090d92a80dbe8383a7d2284e774b574534":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"structural_metadata","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"00b5dbe9655a904877a8da11fb4662090d92a80dbe8383a7d2284e774b574534","st":[57,810,3],"unstructured":"yes","targets":["method_result:GetAll#/methods/GetAll/returns/$defs/ManagedPluginObject/properties/object_path","method_result:GetManagedObjects#/methods/GetManagedObjects/returns/$defs/ManagedPluginObject/properties/object_path"]},
"group#7dd61cd4d9e4b6da59c26bad241b7f61e40c7763143071a35b8192b496bcd6dd":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"structural_metadata","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7dd61cd4d9e4b6da59c26bad241b7f61e40c7763143071a35b8192b496bcd6dd","st":[57,470,3],"unstructured":"yes","targets":["method_result:GetAll#/methods/GetAll/returns/$defs/ManagedPluginObject/properties/interface_name","method_result:GetManagedObjects#/methods/GetManagedObjects/returns/$defs/ManagedPluginObject/properties/interface_name"]},
"group#83cf0105c391cd8e0e5bcdee8d19d4fb601f30c62b9cb964ef02ee76d474f411":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"code_schema","ip":[20,980],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"83cf0105c391cd8e0e5bcdee8d19d4fb601f30c62b9cb964ef02ee76d474f411","st":[26,1000,3],"unstructured":"yes","targets":["method_result:GetAll#/methods/GetAll/returns/$defs/ManagedPluginObject/properties/schema_hash","method_result:GetManagedObjects#/methods/GetManagedObjects/returns/$defs/ManagedPluginObject/properties/schema_hash"]},
"group#1668542731a1893fb7e132e0b7dbe9953256fa9ecb13ac82703105c9ca5ae7c9":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"structural_metadata","ip":[70,940],"pii":[350,650]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1668542731a1893fb7e132e0b7dbe9953256fa9ecb13ac82703105c9ca5ae7c9","st":[35,750,3],"unstructured":"yes","targets":["method_result:GetAll#/methods/GetAll/returns/$defs/ManagedPluginObject/properties/properties","method_result:GetManagedObjects#/methods/GetManagedObjects/returns/$defs/ManagedPluginObject/properties/properties"]},
"group#c459e96980f63f91062466fcd2ae874cf1c46cc7e70b54d913be3051b0c216bd":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"structural_metadata","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c459e96980f63f91062466fcd2ae874cf1c46cc7e70b54d913be3051b0c216bd","st":[1,1000,3],"unstructured":"no","targets":["method_result:GetAll#/methods/GetAll/returns/$defs/ManagedPluginObject/properties/projection_available","method_result:GetManagedObjects#/methods/GetManagedObjects/returns/$defs/ManagedPluginObject/properties/projection_available"]},
"group#41c6240f7d62ea4c7e1ed04bb4b9b17e0f8c505343159b4cf5cee00ba3a649e3":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"application_component","ip":[60,950],"pii":[290,710]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"41c6240f7d62ea4c7e1ed04bb4b9b17e0f8c505343159b4cf5cee00ba3a649e3","st":[6,730,3],"unstructured":"yes","targets":["method_result:Set#/methods/Set/returns/properties/result"]},
"group#9346ce5be2a015b4197fdd8801790f9d5747072811ffbf64c330345a77ccb928":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"code_schema","ip":[120,880],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"9346ce5be2a015b4197fdd8801790f9d5747072811ffbf64c330345a77ccb928","st":[15,640,3],"unstructured":"yes","targets":["method_result:Introspect#/methods/Introspect/returns/properties/xml"]},
"group#8ad42b28348fe3d060b85921cba9d96b07c0682b1bf437d13ad5ccd3697b2ab9":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"code_schema","ip":[30,970],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8ad42b28348fe3d060b85921cba9d96b07c0682b1bf437d13ad5ccd3697b2ab9","st":[65,1000,2],"unstructured":"yes","targets":["method_input:Get#/methods/Get/args"]},
"group#93d5e08ecdeddfc9833faa333c0560d3bfb409b6f3903c886f1cf5d5c69de131":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"code_schema","ip":[30,970],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"93d5e08ecdeddfc9833faa333c0560d3bfb409b6f3903c886f1cf5d5c69de131","st":[58,1000,2],"unstructured":"no","targets":["method_input:Get#/methods/Get/args/additionalProperties"]},
"group#b72690a9b09452c168ac08d9f17bf94e8e6c14506990211e1af8d566b68ec3b8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"structural_metadata","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b72690a9b09452c168ac08d9f17bf94e8e6c14506990211e1af8d566b68ec3b8","st":[57,460,3],"unstructured":"yes","targets":["method_input:Get#/methods/Get/args/properties/interface_name"]},
"group#01802d1f0e0b01a638867e83b1c00db4c85792a2659e7953ab98af122b237c72":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"structural_metadata","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"01802d1f0e0b01a638867e83b1c00db4c85792a2659e7953ab98af122b237c72","st":[57,920,3],"unstructured":"yes","targets":["method_input:Get#/methods/Get/args/properties/plugin_id"]},
"group#0fe9827251a50c32e3e041a5744348f13fdcab213d8f1b57c009961d9e6d9f1b":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_157","chunk_sha256":"1299269ea94776efcdfb12941fbc444a687e582262e03760569ec1d192d19217","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":380,"context":"structural_metadata"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"0fe9827251a50c32e3e041a5744348f13fdcab213d8f1b57c009961d9e6d9f1b","st":[5,550,3],"unstructured":"yes","targets":["method_input:Get#/methods/Get/args/properties/property_name"]},
"group#728197f8657e5b40d8d458ce182adede784719a5d4d94f5cc7276261da787f55":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"code_schema","ip":[50,960],"pii":[200,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"728197f8657e5b40d8d458ce182adede784719a5d4d94f5cc7276261da787f55","st":[65,1000,2],"unstructured":"yes","targets":["method_result:Get#/methods/Get/returns"]},
"group#92e2b609be4c7b97bce8c112a06e7cf1f0985832af6eb984e4f2725ec58e829c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"structural_metadata","ip":[20,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"92e2b609be4c7b97bce8c112a06e7cf1f0985832af6eb984e4f2725ec58e829c","st":[57,890,3],"unstructured":"yes","targets":["method_result:Get#/methods/Get/returns/properties/plugin_id"]},
"group#01d29d9b37fd9cbe4e825e715179aea3ca2ec3d9e0fae1ea047009d92c9ad95a":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_263","chunk_sha256":"1299269ea94776efcdfb12941fbc444a687e582262e03760569ec1d192d19217","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":540,"context":"structural_metadata"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"01d29d9b37fd9cbe4e825e715179aea3ca2ec3d9e0fae1ea047009d92c9ad95a","st":[5,490,3],"unstructured":"yes","targets":["method_result:Get#/methods/Get/returns/properties/property_name"]},
"group#3be61f68851118b02b079b7b2a09d505c6c7521aeac47c5a04a3e4b2410ed9a2":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":280,"context":"structural_metadata","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3be61f68851118b02b079b7b2a09d505c6c7521aeac47c5a04a3e4b2410ed9a2","st":[1,1000,3],"unstructured":"no","targets":["method_result:Get#/methods/Get/returns/properties/read_only"]},
"group#569c10f13d70d29296d7eda201ca31f939239c772bba2ccb820fe340db0e23f4":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"structural_metadata","ip":[30,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"569c10f13d70d29296d7eda201ca31f939239c772bba2ccb820fe340db0e23f4","st":[26,1000,3],"unstructured":"yes","targets":["method_result:Get#/methods/Get/returns/properties/schema_hash"]},
"group#71d15b4a444e9b70ad8050fe8ac49b3fb597e101acc1dfdb623735e5cb818d0a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"arbitrary_content","ip":[50,950],"pii":[510,510]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"71d15b4a444e9b70ad8050fe8ac49b3fb597e101acc1dfdb623735e5cb818d0a","st":[6,960,3],"unstructured":"yes","targets":["method_result:Get#/methods/Get/returns/properties/value"]},
"group#365a10c6f75c15b0b9bebb0f0a92cf67d75d34bba4179729526444f63cff71da":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"code_schema","ip":[20,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"365a10c6f75c15b0b9bebb0f0a92cf67d75d34bba4179729526444f63cff71da","st":[65,1000,2],"unstructured":"no","targets":["method_input:GetAll#/methods/GetAll/args"]},
"group#06b39c0ad6f8ba4033da6b674b46420cc42cd6ef61c5ab5ec46e2bd79c2f5638":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"code_schema","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"06b39c0ad6f8ba4033da6b674b46420cc42cd6ef61c5ab5ec46e2bd79c2f5638","st":[58,1000,2],"unstructured":"no","targets":["method_input:GetAll#/methods/GetAll/args/additionalProperties"]},
"group#910461ea3c2fb1c8effba3135f05d3f8231d6ef4509264583f5361ac77d95086":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"structural_metadata","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"910461ea3c2fb1c8effba3135f05d3f8231d6ef4509264583f5361ac77d95086","st":[57,550,3],"unstructured":"yes","targets":["method_input:GetAll#/methods/GetAll/args/properties/interface_name"]},
"group#4aa466654016b23018ce292da1647774a9ac6c2c3f8bb7c6dadaf85810884182":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"structural_metadata","ip":[20,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"4aa466654016b23018ce292da1647774a9ac6c2c3f8bb7c6dadaf85810884182","st":[57,910,3],"unstructured":"yes","targets":["method_input:GetAll#/methods/GetAll/args/properties/plugin_id"]},
"group#07e311126b22aa1060d90e0124a95aab5a6ff0d88d18681cfd9a6fa0fd1936bb":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"code_schema","ip":[20,980],"pii":[170,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"07e311126b22aa1060d90e0124a95aab5a6ff0d88d18681cfd9a6fa0fd1936bb","st":[65,1000,2],"unstructured":"yes","targets":["method_result:GetAll#/methods/GetAll/returns"]},
"group#7a8b31d034ede83372e61b86a2ee2cae5fccef1812177d49c7d16cefcebd8c87":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"code_schema","ip":[20,980],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7a8b31d034ede83372e61b86a2ee2cae5fccef1812177d49c7d16cefcebd8c87","st":[65,960,3],"unstructured":"yes","targets":["method_result:GetAll#/methods/GetAll/returns/$defs/ManagedPluginObject","method_result:GetManagedObjects#/methods/GetManagedObjects/returns/$defs/ManagedPluginObject"]},
"group#0d0a5a4836c293b14d21b4f8a65cf2343350696049d7e7c0fa587843546b937d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"structural_metadata","ip":[40,960],"pii":[270,730]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0d0a5a4836c293b14d21b4f8a65cf2343350696049d7e7c0fa587843546b937d","st":[6,410,3],"unstructured":"yes","targets":["method_result:GetAll#/methods/GetAll/returns/$defs/ManagedPluginObject/properties/properties/additionalProperties","method_result:GetManagedObjects#/methods/GetManagedObjects/returns/$defs/ManagedPluginObject/properties/properties/additionalProperties"]},
"group#6f26044d4c55f55ebed85d4c5ba2e18560930fdd220b98dd3cc0e34ee79147c1":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"structural_metadata","ip":[20,980],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6f26044d4c55f55ebed85d4c5ba2e18560930fdd220b98dd3cc0e34ee79147c1","st":[65,620,3],"unstructured":"yes","targets":["method_result:GetAll#/methods/GetAll/returns/properties/object"]},
"group#b33ff86ca794d2271cfc701d6a1d7735d18c4fa8d191d06e4530ae2a49903d2b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"code_schema","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b33ff86ca794d2271cfc701d6a1d7735d18c4fa8d191d06e4530ae2a49903d2b","st":[65,1000,2],"unstructured":"no","targets":["method_input:GetMachineId#/methods/GetMachineId/args"]},
"group#a0426c8e015e6f5ecf960695f0519721a873e997f9b7b02f5d835e9b76faed8b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"code_schema","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a0426c8e015e6f5ecf960695f0519721a873e997f9b7b02f5d835e9b76faed8b","st":[58,1000,2],"unstructured":"no","targets":["method_input:GetMachineId#/methods/GetMachineId/args/additionalProperties"]},
"group#e0c7857f0a687e6059afb6bf73226487690b9e44be94b53be3cfc19230be131b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"structural_metadata","ip":[20,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e0c7857f0a687e6059afb6bf73226487690b9e44be94b53be3cfc19230be131b","st":[57,910,3],"unstructured":"yes","targets":["method_input:GetMachineId#/methods/GetMachineId/args/properties/plugin_id"]},
"group#37a20c7e794f9a98d6da5d7161627e076d4ecf59d83c16f083cb0279f1a9ad1e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"code_schema","ip":[30,980],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"37a20c7e794f9a98d6da5d7161627e076d4ecf59d83c16f083cb0279f1a9ad1e","st":[65,1000,2],"unstructured":"yes","targets":["method_result:GetMachineId#/methods/GetMachineId/returns"]},
"group#6c116c6eb0d3997ed6606cda1be11ba2086a0e785542825c9ff604195c1d4afe":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_977a3746f2ab4b789b86d8eb_structured-v3_3","chunk_sha256":"4fb32ed32c0a1f46007c8536d3f64cebeec497746be5c7cb1d3f1220ba54641c","source_sha256":"03b5f397d4b970a7ee33c7c1181f0d9384d24de9ee3cff091ce3aae7215f4364","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/ia/ia-4.md","version_id":"ver_977a3746f2ab4b789b86d8eb"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":430,"context":"structural_metadata"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"6c116c6eb0d3997ed6606cda1be11ba2086a0e785542825c9ff604195c1d4afe","st":[24,700,3],"unstructured":"yes","targets":["method_result:GetMachineId#/methods/GetMachineId/returns/properties/machine_id"]},
"group#b7fd2ec3ef176d5c08b03c0b018f004fd0e4c4e414439334bf227d249e3f315c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"structural_metadata","ip":[20,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b7fd2ec3ef176d5c08b03c0b018f004fd0e4c4e414439334bf227d249e3f315c","st":[57,910,3],"unstructured":"yes","targets":["method_result:GetMachineId#/methods/GetMachineId/returns/properties/plugin_id"]},
"group#6deb28db3ea6259bd24c09b83d32f7f602546eb3c2f3a8b51be6770f06728d31":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"code_schema","ip":[20,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6deb28db3ea6259bd24c09b83d32f7f602546eb3c2f3a8b51be6770f06728d31","st":[65,1000,2],"unstructured":"no","targets":["method_input:GetManagedObjects#/methods/GetManagedObjects/args"]},
"group#2e3b9db8c92657d3aa0b9468195a9cc37867fcf272af02e942f415718d97b011":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"code_schema","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2e3b9db8c92657d3aa0b9468195a9cc37867fcf272af02e942f415718d97b011","st":[58,1000,2],"unstructured":"no","targets":["method_input:GetManagedObjects#/methods/GetManagedObjects/args/additionalProperties"]},
"group#8f956c6eb0a3a5616c1c801d83ced3d7adfb65d72da056d145541f51f12f8feb":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_5110e9346585a29f0d050ece_structured-v3_1","chunk_sha256":"f1572e54bf9256b9751631bb036058f9d861982f9e035412022fa0615cc51cee","source_sha256":"99350de5e6f86864691ff87091a5ef07c0698abc1f5511e026a83c2a1f56b36e","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/docs/reference/third-party-result-schema-IBM-SCC.md","version_id":"ver_5110e9346585a29f0d050ece"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"8f956c6eb0a3a5616c1c801d83ced3d7adfb65d72da056d145541f51f12f8feb","st":[65,1000,2],"unstructured":"yes","targets":["method_result:GetManagedObjects#/methods/GetManagedObjects/returns"]},
"group#1c281299ab91d01436d8b13346ab13b0baaef14a8d40344650c7f3935318d013":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_ffff43f05a7a24624fecd1f3_structured-v3_5","chunk_sha256":"078e22dc8db892a809270d5954396b8d5dd640a01b4c7027f599df3df28e86a7","source_sha256":"ce95b3b3ea8de87c020ad4a91075241f6f863a77afe212ee828009830d6042d1","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_component_schema.json","version_id":"ver_ffff43f05a7a24624fecd1f3"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"1c281299ab91d01436d8b13346ab13b0baaef14a8d40344650c7f3935318d013","st":[3,990,3],"unstructured":"yes","targets":["method_result:GetManagedObjects#/methods/GetManagedObjects/returns/properties/objects"]},
"group#b14702c71bfc6eaa02a975431cb8cdb4877c83011b63d76ce92b451c149d3623":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"code_schema","ip":[50,960],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b14702c71bfc6eaa02a975431cb8cdb4877c83011b63d76ce92b451c149d3623","st":[59,1000,2],"unstructured":"yes","targets":["method_result:GetManagedObjects#/methods/GetManagedObjects/returns/properties/objects/items"]},
"group#7576aa4fe77bf1def8a60494098f5414fc6927d53cb9d9647f03cd2359b7cdac":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"code_schema","ip":[40,970],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7576aa4fe77bf1def8a60494098f5414fc6927d53cb9d9647f03cd2359b7cdac","st":[65,1000,2],"unstructured":"no","targets":["method_input:Introspect#/methods/Introspect/args"]},
"group#a717e9deab1ef38328dd15f102886ecd82686c56b18988c1e3659e69db88a935":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"code_schema","ip":[20,980],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a717e9deab1ef38328dd15f102886ecd82686c56b18988c1e3659e69db88a935","st":[58,1000,2],"unstructured":"no","targets":["method_input:Introspect#/methods/Introspect/args/additionalProperties"]},
"group#9f5df28407d4b395ad90407c0c2bd98cec6e64105f13a1361034e99006420dcf":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"structural_metadata","ip":[20,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9f5df28407d4b395ad90407c0c2bd98cec6e64105f13a1361034e99006420dcf","st":[57,930,3],"unstructured":"yes","targets":["method_input:Introspect#/methods/Introspect/args/properties/plugin_id"]},
"group#b66fcbb591083908513e5b98512dc73fa35298053a86adaf39e60ee5603f2ef1":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"code_schema","ip":[40,970],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b66fcbb591083908513e5b98512dc73fa35298053a86adaf39e60ee5603f2ef1","st":[65,1000,2],"unstructured":"yes","targets":["method_result:Introspect#/methods/Introspect/returns"]},
"group#85fd75a39fe1fcbb1c5a179b237580857d414490e7f0019295fdb9620a552002":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"structural_metadata","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"85fd75a39fe1fcbb1c5a179b237580857d414490e7f0019295fdb9620a552002","st":[57,720,3],"unstructured":"yes","targets":["method_result:Introspect#/methods/Introspect/returns/properties/object_path"]},
"group#cdd3d09f6c586a888fc4750e09090f4f4cada358cd23b34a83f29d68210294a3":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"structural_metadata","ip":[20,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cdd3d09f6c586a888fc4750e09090f4f4cada358cd23b34a83f29d68210294a3","st":[57,900,3],"unstructured":"yes","targets":["method_result:Introspect#/methods/Introspect/returns/properties/plugin_id"]},
"group#0b04d2f8a667dd8e40aabc7d08632cd97d74d35a4eb0b2154642eac0c835550e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[50,960],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"0b04d2f8a667dd8e40aabc7d08632cd97d74d35a4eb0b2154642eac0c835550e","st":[26,1000,3],"unstructured":"yes","targets":["method_result:Introspect#/methods/Introspect/returns/properties/schema_hash"]},
"group#9bc54d4ce105cd585b60e30f6d31cbbc73e6d75d81d8e3e418b9eb05b461da98":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[20,980],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9bc54d4ce105cd585b60e30f6d31cbbc73e6d75d81d8e3e418b9eb05b461da98","st":[65,1000,2],"unstructured":"no","targets":["method_input:Ping#/methods/Ping/args"]},
"group#f253368e12846c51aab35f269752f6c7dd791662b43917e4305b25b7c13eb16e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"code_schema","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f253368e12846c51aab35f269752f6c7dd791662b43917e4305b25b7c13eb16e","st":[58,1000,2],"unstructured":"no","targets":["method_input:Ping#/methods/Ping/args/additionalProperties"]},
"group#4b1a6ea911146acd0f5374bafda9a8c6b81370fe9d50d3e07e2d89274cc1355b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"structural_metadata","ip":[20,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4b1a6ea911146acd0f5374bafda9a8c6b81370fe9d50d3e07e2d89274cc1355b","st":[57,930,3],"unstructured":"yes","targets":["method_input:Ping#/methods/Ping/args/properties/plugin_id"]},
"group#851a1058fd3d0dc355625d7b3643e965affdd230704b3568ef8b523d6b21b9ba":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"code_schema","ip":[40,960],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"851a1058fd3d0dc355625d7b3643e965affdd230704b3568ef8b523d6b21b9ba","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:Ping#/methods/Ping/returns"]},
"group#55d31b8d316cb22a0616b243f7933c55e10c54a168aaeea54a2c76aeb5ccb640":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"structural_metadata","ip":[40,970],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"55d31b8d316cb22a0616b243f7933c55e10c54a168aaeea54a2c76aeb5ccb640","st":[57,710,3],"unstructured":"yes","targets":["method_result:Ping#/methods/Ping/returns/properties/object_path"]},
"group#6dd0f5e9f65ac3a3e811e045e9c0e3694be20a4f390e9972ed29cc02ae1dbcf9":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"structural_metadata","ip":[20,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6dd0f5e9f65ac3a3e811e045e9c0e3694be20a4f390e9972ed29cc02ae1dbcf9","st":[57,920,3],"unstructured":"yes","targets":["method_result:Ping#/methods/Ping/returns/properties/plugin_id"]},
"group#62fd3fdf870b3dc985a05fb604027333ae59500d5cc54610bd10d8aeb0c3f105":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"structural_metadata","ip":[30,980],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"62fd3fdf870b3dc985a05fb604027333ae59500d5cc54610bd10d8aeb0c3f105","st":[26,1000,3],"unstructured":"yes","targets":["method_result:Ping#/methods/Ping/returns/properties/schema_hash"]},
"group#0748d2d7ecb5d5f9a4229876c6528cf7e27dd1c79cbf7da42556a86df73cd88c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"code_schema","ip":[40,970],"pii":[170,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0748d2d7ecb5d5f9a4229876c6528cf7e27dd1c79cbf7da42556a86df73cd88c","st":[65,1000,2],"unstructured":"yes","targets":["method_input:Set#/methods/Set/args"]},
"group#33521d59adc9bd91051c1d19c23489d81cfc38ad8578d8c7a1a81f56923873f3":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"code_schema","ip":[50,950],"pii":[180,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"33521d59adc9bd91051c1d19c23489d81cfc38ad8578d8c7a1a81f56923873f3","st":[58,1000,2],"unstructured":"no","targets":["method_input:Set#/methods/Set/args/additionalProperties"]},
"group#42b56b0bc7a16419603e65b2ce1f75942036ed400bb61353dc52354f4af0fba5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"code_schema","ip":[20,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"42b56b0bc7a16419603e65b2ce1f75942036ed400bb61353dc52354f4af0fba5","st":[57,370,3],"unstructured":"yes","targets":["method_input:Set#/methods/Set/args/properties/interface_name"]},
"group#2c15f116bd36f6d4abaf1d4a5409689e42bea67b037293622e38c8d10b29ae7e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"code_schema","ip":[20,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2c15f116bd36f6d4abaf1d4a5409689e42bea67b037293622e38c8d10b29ae7e","st":[57,890,3],"unstructured":"yes","targets":["method_input:Set#/methods/Set/args/properties/plugin_id"]},
"group#f2654f19163bd2455fd323a6f75f57ded0cfd783c126af69a8f503602582f71e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"code_schema","ip":[20,980],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f2654f19163bd2455fd323a6f75f57ded0cfd783c126af69a8f503602582f71e","st":[5,790,3],"unstructured":"yes","targets":["method_input:Set#/methods/Set/args/properties/property_name"]},
"group#74aa5d3a493cbfd00ef2627f311f39023d27979fdcf2d042e4ca8b0a7d2feda1":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"structural_metadata","ip":[40,960],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"74aa5d3a493cbfd00ef2627f311f39023d27979fdcf2d042e4ca8b0a7d2feda1","st":[65,1000,2],"unstructured":"yes","targets":["method_result:Set#/methods/Set/returns"]},
"group#26afad2b26ffd2ae2cdbf0cc56015ba23f8f12e2aa83132e8a58a06575a49932":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"workflow_operation","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"26afad2b26ffd2ae2cdbf0cc56015ba23f8f12e2aa83132e8a58a06575a49932","st":[26,1000,3],"unstructured":"yes","targets":["method_result:Set#/methods/Set/returns/properties/event_hash"]},
"group#242f74451fc33e4e0da85519cc43eb54acb69a2d37d9905744b4bd6fcdad4e9e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"workflow_operation","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"242f74451fc33e4e0da85519cc43eb54acb69a2d37d9905744b4bd6fcdad4e9e","st":[24,360,3],"unstructured":"no","targets":["method_result:Set#/methods/Set/returns/properties/event_id"]},
"group#20bb4689a10f707aef1b5ea52801c100ae18b5d006070281eccba7249f9a1c7d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"workflow_operation","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"20bb4689a10f707aef1b5ea52801c100ae18b5d006070281eccba7249f9a1c7d","st":[66,410,3],"unstructured":"yes","targets":["method_result:Set#/methods/Set/returns/properties/method"]},
"group#c6280516c3945a440f3758bb3cf1682e318afbc99ed851d1a15aac5ef3be75f9":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"structural_metadata","ip":[20,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c6280516c3945a440f3758bb3cf1682e318afbc99ed851d1a15aac5ef3be75f9","st":[57,900,3],"unstructured":"yes","targets":["method_result:Set#/methods/Set/returns/properties/plugin_id"]},
"group#e79278e0ec6f4c189cfb456707cacc8798e09c631339b0f942f97182a433b431":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"code_schema","ip":[20,980],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e79278e0ec6f4c189cfb456707cacc8798e09c631339b0f942f97182a433b431","st":[5,810,3],"unstructured":"yes","targets":["method_result:Set#/methods/Set/returns/properties/property_name"]}
}"####,
    }
}
// End source-owned Jev field context.
