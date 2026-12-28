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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"application_component","ip":[80,920],"pii":[470,530]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"139741168d15db8bd633f078602eb9f49780ddd2c38a6a11179d4ac48d9adfa8","st":[6,900,3],"unstructured":"yes","semantic_type_hint":"content_payload"} */ /// A native JSON value checked against the target plugin's sealed field.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"structural_metadata","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"bd9a8c51b1cfce611e04bf20eb4fca39e0f065d963915dfb09202fcd5f3421ef","st":[57,930,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub plugin_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"structural_metadata","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7c0dc090de800f57cac0e639047866aae740af09aec2b98a0a8779ebd931216b","st":[57,810,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub object_path: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"structural_metadata","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a0bc5fece6d58855853e26864e5a03cb209f75fa0f3fa3d1f0456caf917dd458","st":[57,470,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub interface_name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"code_schema","ip":[20,980],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"3f22a296786db69a77577c8608aef9b3b89cf77a592e3327d94759c6d738db06","st":[26,1000,3],"unstructured":"yes","semantic_type_hint":"hash_digest"} */ pub schema_hash: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"structural_metadata","ip":[70,940],"pii":[350,650]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"49619ea94181e2a05d8e5c288b71a7319635c1e5759953497df79f6fbfacf4e4","st":[35,750,3],"unstructured":"yes","semantic_type_hint":"map"} */ /// Only fields declared by this sealed plugin and present in public SHM.
    pub properties: std::collections::BTreeMap<String, serde_json::Value>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"structural_metadata","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d7952ee36b3636cd5aff05bfb55719b6f2599c7fb0ed0a69c7890a42bdb7fd34","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ pub projection_available: bool,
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"application_component","ip":[60,950],"pii":[290,710]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"1c6ee2c801be30cca22fbe42c360e3f9520e3f068e7f996f93ccd0509aa60395","st":[6,730,3],"unstructured":"yes","semantic_type_hint":"content_payload"} */ /// The mapped mutation's actual result; no requested-value echo.
    pub result: serde_json::Value,
    pub event_id: u64,
    pub event_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct IntrospectOutput {
    pub plugin_id: String,
    pub object_path: String,
    pub schema_hash: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"code_schema","ip":[120,880],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"a11c8cf90a7a0671b976983eead0b0b27a717ad5c2817db25978c738eb21370b","st":[15,640,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Canonical PluginV1 ABI with sealed method/field metadata annotations.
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
"group#139741168d15db8bd633f078602eb9f49780ddd2c38a6a11179d4ac48d9adfa8":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"application_component","ip":[80,920],"pii":[470,530]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"139741168d15db8bd633f078602eb9f49780ddd2c38a6a11179d4ac48d9adfa8","st":[6,900,3],"unstructured":"yes","targets":["method_input:Set#/methods/Set/args/properties/value"]},
"group#bd9a8c51b1cfce611e04bf20eb4fca39e0f065d963915dfb09202fcd5f3421ef":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"structural_metadata","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"bd9a8c51b1cfce611e04bf20eb4fca39e0f065d963915dfb09202fcd5f3421ef","st":[57,930,3],"unstructured":"yes","targets":["method_result:GetAll#/methods/GetAll/returns/$defs/ManagedPluginObject/properties/plugin_id","method_result:GetManagedObjects#/methods/GetManagedObjects/returns/$defs/ManagedPluginObject/properties/plugin_id"]},
"group#7c0dc090de800f57cac0e639047866aae740af09aec2b98a0a8779ebd931216b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"structural_metadata","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7c0dc090de800f57cac0e639047866aae740af09aec2b98a0a8779ebd931216b","st":[57,810,3],"unstructured":"yes","targets":["method_result:GetAll#/methods/GetAll/returns/$defs/ManagedPluginObject/properties/object_path","method_result:GetManagedObjects#/methods/GetManagedObjects/returns/$defs/ManagedPluginObject/properties/object_path"]},
"group#a0bc5fece6d58855853e26864e5a03cb209f75fa0f3fa3d1f0456caf917dd458":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"structural_metadata","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a0bc5fece6d58855853e26864e5a03cb209f75fa0f3fa3d1f0456caf917dd458","st":[57,470,3],"unstructured":"yes","targets":["method_result:GetAll#/methods/GetAll/returns/$defs/ManagedPluginObject/properties/interface_name","method_result:GetManagedObjects#/methods/GetManagedObjects/returns/$defs/ManagedPluginObject/properties/interface_name"]},
"group#3f22a296786db69a77577c8608aef9b3b89cf77a592e3327d94759c6d738db06":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"code_schema","ip":[20,980],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"3f22a296786db69a77577c8608aef9b3b89cf77a592e3327d94759c6d738db06","st":[26,1000,3],"unstructured":"yes","targets":["method_result:GetAll#/methods/GetAll/returns/$defs/ManagedPluginObject/properties/schema_hash","method_result:GetManagedObjects#/methods/GetManagedObjects/returns/$defs/ManagedPluginObject/properties/schema_hash"]},
"group#49619ea94181e2a05d8e5c288b71a7319635c1e5759953497df79f6fbfacf4e4":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"structural_metadata","ip":[70,940],"pii":[350,650]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"49619ea94181e2a05d8e5c288b71a7319635c1e5759953497df79f6fbfacf4e4","st":[35,750,3],"unstructured":"yes","targets":["method_result:GetAll#/methods/GetAll/returns/$defs/ManagedPluginObject/properties/properties","method_result:GetManagedObjects#/methods/GetManagedObjects/returns/$defs/ManagedPluginObject/properties/properties"]},
"group#d7952ee36b3636cd5aff05bfb55719b6f2599c7fb0ed0a69c7890a42bdb7fd34":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"structural_metadata","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d7952ee36b3636cd5aff05bfb55719b6f2599c7fb0ed0a69c7890a42bdb7fd34","st":[1,1000,3],"unstructured":"no","targets":["method_result:GetAll#/methods/GetAll/returns/$defs/ManagedPluginObject/properties/projection_available","method_result:GetManagedObjects#/methods/GetManagedObjects/returns/$defs/ManagedPluginObject/properties/projection_available"]},
"group#1c6ee2c801be30cca22fbe42c360e3f9520e3f068e7f996f93ccd0509aa60395":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"application_component","ip":[60,950],"pii":[290,710]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"1c6ee2c801be30cca22fbe42c360e3f9520e3f068e7f996f93ccd0509aa60395","st":[6,730,3],"unstructured":"yes","targets":["method_result:Set#/methods/Set/returns/properties/result"]},
"group#a11c8cf90a7a0671b976983eead0b0b27a717ad5c2817db25978c738eb21370b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"code_schema","ip":[120,880],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"a11c8cf90a7a0671b976983eead0b0b27a717ad5c2817db25978c738eb21370b","st":[15,640,3],"unstructured":"yes","targets":["method_result:Introspect#/methods/Introspect/returns/properties/xml"]},
"group#6b4ede7bf4165b631f1c1dd043616efdcedf418bea183cf93e7a626d512655f7":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"code_schema","ip":[30,970],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6b4ede7bf4165b631f1c1dd043616efdcedf418bea183cf93e7a626d512655f7","st":[65,1000,2],"unstructured":"yes","targets":["method_input:Get#/methods/Get/args"]},
"group#fba406ca0e592e7451c7629743c62eaab45361ccd525bcf88635bc85687c3cb7":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"code_schema","ip":[30,970],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"fba406ca0e592e7451c7629743c62eaab45361ccd525bcf88635bc85687c3cb7","st":[58,1000,2],"unstructured":"no","targets":["method_input:Get#/methods/Get/args/additionalProperties"]},
"group#4ede83d456b1ca29e90fcdc5c668e3bac295ad309a3c582f4da361c1fac3e85e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"structural_metadata","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4ede83d456b1ca29e90fcdc5c668e3bac295ad309a3c582f4da361c1fac3e85e","st":[57,460,3],"unstructured":"yes","targets":["method_input:Get#/methods/Get/args/properties/interface_name"]},
"group#a5f1331208da095c59b7f528788392fb4725b20c6270cc353fef68d811b9c1d6":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"structural_metadata","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a5f1331208da095c59b7f528788392fb4725b20c6270cc353fef68d811b9c1d6","st":[57,920,3],"unstructured":"yes","targets":["method_input:Get#/methods/Get/args/properties/plugin_id"]},
"group#d374f0d2cbe0e2449b7d1a57753e00bf12e392ff2a5aa829199aa2b92577bf11":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_157","chunk_sha256":"1299269ea94776efcdfb12941fbc444a687e582262e03760569ec1d192d19217","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":380,"context":"structural_metadata"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"d374f0d2cbe0e2449b7d1a57753e00bf12e392ff2a5aa829199aa2b92577bf11","st":[5,550,3],"unstructured":"yes","targets":["method_input:Get#/methods/Get/args/properties/property_name"]},
"group#794b8d2df9bcf57a1e3aafc9c2fba92d961e8ae9550eff9d5ca57e47929921a5":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"code_schema","ip":[50,960],"pii":[200,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"794b8d2df9bcf57a1e3aafc9c2fba92d961e8ae9550eff9d5ca57e47929921a5","st":[65,1000,2],"unstructured":"yes","targets":["method_result:Get#/methods/Get/returns"]},
"group#3c96901ced0087aee2b81ad71e9d9c46835ec31fc154a8f4b4521a8dbf5f33f9":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"structural_metadata","ip":[20,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3c96901ced0087aee2b81ad71e9d9c46835ec31fc154a8f4b4521a8dbf5f33f9","st":[57,890,3],"unstructured":"yes","targets":["method_result:Get#/methods/Get/returns/properties/plugin_id"]},
"group#12db0d91cb8449fdae1bbe34a6d96dded39080ee753a1ed0a45e0fcd26c850cf":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_263","chunk_sha256":"1299269ea94776efcdfb12941fbc444a687e582262e03760569ec1d192d19217","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":540,"context":"structural_metadata"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"12db0d91cb8449fdae1bbe34a6d96dded39080ee753a1ed0a45e0fcd26c850cf","st":[5,490,3],"unstructured":"yes","targets":["method_result:Get#/methods/Get/returns/properties/property_name"]},
"group#cd75eff4623c9f3a5fafbf284c4b48201551ae712b26df58b69aa77c47623126":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":280,"context":"structural_metadata","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cd75eff4623c9f3a5fafbf284c4b48201551ae712b26df58b69aa77c47623126","st":[1,1000,3],"unstructured":"no","targets":["method_result:Get#/methods/Get/returns/properties/read_only"]},
"group#df5873af23b4ce03d8b362989fd6c29f14e25de8524cbc9f45ab2063755b8ca8":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"structural_metadata","ip":[30,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"df5873af23b4ce03d8b362989fd6c29f14e25de8524cbc9f45ab2063755b8ca8","st":[26,1000,3],"unstructured":"yes","targets":["method_result:Get#/methods/Get/returns/properties/schema_hash"]},
"group#32182bcdfe83b9db6706d6633d3d154499c6bcc58a3091bd1beb5b3ff7c57061":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"arbitrary_content","ip":[50,950],"pii":[510,510]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"32182bcdfe83b9db6706d6633d3d154499c6bcc58a3091bd1beb5b3ff7c57061","st":[6,960,3],"unstructured":"yes","targets":["method_result:Get#/methods/Get/returns/properties/value"]},
"group#74fb038deefeed3e90c532d176521ea8c279ca3a9587f03bf5d084cf404c01a7":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"code_schema","ip":[20,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"74fb038deefeed3e90c532d176521ea8c279ca3a9587f03bf5d084cf404c01a7","st":[65,1000,2],"unstructured":"no","targets":["method_input:GetAll#/methods/GetAll/args"]},
"group#42e7bc69f6a9518dfa3a0966158334880aabc24b1682fbf030ad2d601f0ceaeb":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"code_schema","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"42e7bc69f6a9518dfa3a0966158334880aabc24b1682fbf030ad2d601f0ceaeb","st":[58,1000,2],"unstructured":"no","targets":["method_input:GetAll#/methods/GetAll/args/additionalProperties"]},
"group#9302f04ae9316e9fd64079266692b9bae5cf7df86671c3bc3c3eb74cb93cad11":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"structural_metadata","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9302f04ae9316e9fd64079266692b9bae5cf7df86671c3bc3c3eb74cb93cad11","st":[57,550,3],"unstructured":"yes","targets":["method_input:GetAll#/methods/GetAll/args/properties/interface_name"]},
"group#9bdf25c66f1dc5ec5d327130d98e76a286a61249f02a7c82b5811ea6d5067111":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"structural_metadata","ip":[20,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"9bdf25c66f1dc5ec5d327130d98e76a286a61249f02a7c82b5811ea6d5067111","st":[57,910,3],"unstructured":"yes","targets":["method_input:GetAll#/methods/GetAll/args/properties/plugin_id"]},
"group#ba5dd495cd2396f91714b17fa0d5d74cf71f253a210eeed770081f4336781358":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"code_schema","ip":[20,980],"pii":[170,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ba5dd495cd2396f91714b17fa0d5d74cf71f253a210eeed770081f4336781358","st":[65,1000,2],"unstructured":"yes","targets":["method_result:GetAll#/methods/GetAll/returns"]},
"group#a88172a0d10a8cf10e108b6c7d116cf6d258beec43b65de58928b5364504f076":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"code_schema","ip":[20,980],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a88172a0d10a8cf10e108b6c7d116cf6d258beec43b65de58928b5364504f076","st":[65,960,3],"unstructured":"yes","targets":["method_result:GetAll#/methods/GetAll/returns/$defs/ManagedPluginObject","method_result:GetManagedObjects#/methods/GetManagedObjects/returns/$defs/ManagedPluginObject"]},
"group#e741622bfb80f07a26f46f9665d0725827eb5325c251e6e1ff1475a11163f331":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"structural_metadata","ip":[40,960],"pii":[270,730]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e741622bfb80f07a26f46f9665d0725827eb5325c251e6e1ff1475a11163f331","st":[6,410,3],"unstructured":"yes","targets":["method_result:GetAll#/methods/GetAll/returns/$defs/ManagedPluginObject/properties/properties/additionalProperties","method_result:GetManagedObjects#/methods/GetManagedObjects/returns/$defs/ManagedPluginObject/properties/properties/additionalProperties"]},
"group#c28d851b2f52b499c307b7fb774edf537c6736eba9c25631a9edb0434c533345":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"structural_metadata","ip":[20,980],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c28d851b2f52b499c307b7fb774edf537c6736eba9c25631a9edb0434c533345","st":[65,620,3],"unstructured":"yes","targets":["method_result:GetAll#/methods/GetAll/returns/properties/object"]},
"group#6e6011000f720b1834b8d2c5a1eccd5ae39efdaef11aca67149f858e440f8eff":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"code_schema","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6e6011000f720b1834b8d2c5a1eccd5ae39efdaef11aca67149f858e440f8eff","st":[65,1000,2],"unstructured":"no","targets":["method_input:GetMachineId#/methods/GetMachineId/args"]},
"group#a680428f390f39c0a17751306960cb513c169ffcdc3e6570471d791f01c1a25d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"code_schema","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a680428f390f39c0a17751306960cb513c169ffcdc3e6570471d791f01c1a25d","st":[58,1000,2],"unstructured":"no","targets":["method_input:GetMachineId#/methods/GetMachineId/args/additionalProperties"]},
"group#ca31545b838a07ff25aea5aae07b08a2d6041e4e6bf36ae37960750c87d7327d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"structural_metadata","ip":[20,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ca31545b838a07ff25aea5aae07b08a2d6041e4e6bf36ae37960750c87d7327d","st":[57,910,3],"unstructured":"yes","targets":["method_input:GetMachineId#/methods/GetMachineId/args/properties/plugin_id"]},
"group#f63eb1ec78736c71a16489e8456edd9a23d061bcd3b05e77ee10ea1126e5e047":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"code_schema","ip":[30,980],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f63eb1ec78736c71a16489e8456edd9a23d061bcd3b05e77ee10ea1126e5e047","st":[65,1000,2],"unstructured":"yes","targets":["method_result:GetMachineId#/methods/GetMachineId/returns"]},
"group#5644c9dfc8e6b96c476e6b6a975214acfbe12947a8261c0be3c5db11eb1f54f6":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_977a3746f2ab4b789b86d8eb_structured-v3_3","chunk_sha256":"4fb32ed32c0a1f46007c8536d3f64cebeec497746be5c7cb1d3f1220ba54641c","source_sha256":"03b5f397d4b970a7ee33c7c1181f0d9384d24de9ee3cff091ce3aae7215f4364","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/ia/ia-4.md","version_id":"ver_977a3746f2ab4b789b86d8eb"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":430,"context":"structural_metadata"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"5644c9dfc8e6b96c476e6b6a975214acfbe12947a8261c0be3c5db11eb1f54f6","st":[24,700,3],"unstructured":"yes","targets":["method_result:GetMachineId#/methods/GetMachineId/returns/properties/machine_id"]},
"group#67a44ed03c11ac603013eb42e6b203cfaf2fc627a4fb16428e58f52b00d7475b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"structural_metadata","ip":[20,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"67a44ed03c11ac603013eb42e6b203cfaf2fc627a4fb16428e58f52b00d7475b","st":[57,910,3],"unstructured":"yes","targets":["method_result:GetMachineId#/methods/GetMachineId/returns/properties/plugin_id"]},
"group#01573dee814effccffc363f1270cac47fa372cdff3502e4acd8d504fc4cf8701":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"code_schema","ip":[20,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"01573dee814effccffc363f1270cac47fa372cdff3502e4acd8d504fc4cf8701","st":[65,1000,2],"unstructured":"no","targets":["method_input:GetManagedObjects#/methods/GetManagedObjects/args"]},
"group#35d5bed21697e13d8de772a60d5ebe655aad6a08742fdbca6eef4dac40ab11f7":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"code_schema","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"35d5bed21697e13d8de772a60d5ebe655aad6a08742fdbca6eef4dac40ab11f7","st":[58,1000,2],"unstructured":"no","targets":["method_input:GetManagedObjects#/methods/GetManagedObjects/args/additionalProperties"]},
"group#be5365d3fa2b2b7759da624039dcbb4983adc76bcc62448159575c90212895e7":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_5110e9346585a29f0d050ece_structured-v3_1","chunk_sha256":"f1572e54bf9256b9751631bb036058f9d861982f9e035412022fa0615cc51cee","source_sha256":"99350de5e6f86864691ff87091a5ef07c0698abc1f5511e026a83c2a1f56b36e","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/docs/reference/third-party-result-schema-IBM-SCC.md","version_id":"ver_5110e9346585a29f0d050ece"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"be5365d3fa2b2b7759da624039dcbb4983adc76bcc62448159575c90212895e7","st":[65,1000,2],"unstructured":"yes","targets":["method_result:GetManagedObjects#/methods/GetManagedObjects/returns"]},
"group#bd7bc665bfefbdab39995ffddaeae21aedf799ef1f093d2f76129181be5e9987":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_ffff43f05a7a24624fecd1f3_structured-v3_5","chunk_sha256":"078e22dc8db892a809270d5954396b8d5dd640a01b4c7027f599df3df28e86a7","source_sha256":"ce95b3b3ea8de87c020ad4a91075241f6f863a77afe212ee828009830d6042d1","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_component_schema.json","version_id":"ver_ffff43f05a7a24624fecd1f3"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"bd7bc665bfefbdab39995ffddaeae21aedf799ef1f093d2f76129181be5e9987","st":[3,990,3],"unstructured":"yes","targets":["method_result:GetManagedObjects#/methods/GetManagedObjects/returns/properties/objects"]},
"group#fe9f70ebb019a7b8440d5e2841e227ec4878c3b09c2d1fe3c7e3ecd8b52fa0e9":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"code_schema","ip":[50,960],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"fe9f70ebb019a7b8440d5e2841e227ec4878c3b09c2d1fe3c7e3ecd8b52fa0e9","st":[59,1000,2],"unstructured":"yes","targets":["method_result:GetManagedObjects#/methods/GetManagedObjects/returns/properties/objects/items"]},
"group#c705e4f83638150526e3bda7a1f32946fc189e6c7249392551bb3d0f5987acc4":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"code_schema","ip":[40,970],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c705e4f83638150526e3bda7a1f32946fc189e6c7249392551bb3d0f5987acc4","st":[65,1000,2],"unstructured":"no","targets":["method_input:Introspect#/methods/Introspect/args"]},
"group#8bf43f98194b796c3c099662c825f6374c532fe07bfa8cde7f17ae5d3271c5b2":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"code_schema","ip":[20,980],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8bf43f98194b796c3c099662c825f6374c532fe07bfa8cde7f17ae5d3271c5b2","st":[58,1000,2],"unstructured":"no","targets":["method_input:Introspect#/methods/Introspect/args/additionalProperties"]},
"group#fc41b45d9410fcb543b77c46e0d2b2109970b422d58fbb9ab036b05e3e148278":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"structural_metadata","ip":[20,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fc41b45d9410fcb543b77c46e0d2b2109970b422d58fbb9ab036b05e3e148278","st":[57,930,3],"unstructured":"yes","targets":["method_input:Introspect#/methods/Introspect/args/properties/plugin_id"]},
"group#bfa9ce61cc1e9ddd1b1af081c9a09f6814c9a16969391d12b7271a8a08d2b925":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"code_schema","ip":[40,970],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"bfa9ce61cc1e9ddd1b1af081c9a09f6814c9a16969391d12b7271a8a08d2b925","st":[65,1000,2],"unstructured":"yes","targets":["method_result:Introspect#/methods/Introspect/returns"]},
"group#4eeab8de1d1139b8ba779d1ffecfb3a2009b5c627f190b66b9a654bfc74df691":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"structural_metadata","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4eeab8de1d1139b8ba779d1ffecfb3a2009b5c627f190b66b9a654bfc74df691","st":[57,720,3],"unstructured":"yes","targets":["method_result:Introspect#/methods/Introspect/returns/properties/object_path"]},
"group#755e9d8318f6d39cae83ff86057a27bf845ed7212a2cc65c4afab7c549b7a786":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"structural_metadata","ip":[20,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"755e9d8318f6d39cae83ff86057a27bf845ed7212a2cc65c4afab7c549b7a786","st":[57,900,3],"unstructured":"yes","targets":["method_result:Introspect#/methods/Introspect/returns/properties/plugin_id"]},
"group#d76dee441bd3471d1cb6971acd36dc4712de55702eea626dd807283f4921a84a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[50,960],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"d76dee441bd3471d1cb6971acd36dc4712de55702eea626dd807283f4921a84a","st":[26,1000,3],"unstructured":"yes","targets":["method_result:Introspect#/methods/Introspect/returns/properties/schema_hash"]},
"group#437d592edd41033b2d58fcfe27c5db6881b21ba6bc49bfb547f13079857fc56e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[20,980],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"437d592edd41033b2d58fcfe27c5db6881b21ba6bc49bfb547f13079857fc56e","st":[65,1000,2],"unstructured":"no","targets":["method_input:Ping#/methods/Ping/args"]},
"group#c2f3fce6a7c98338c9b905b179a7845802e8f1cef845c2406a58312ae6ddc087":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"code_schema","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c2f3fce6a7c98338c9b905b179a7845802e8f1cef845c2406a58312ae6ddc087","st":[58,1000,2],"unstructured":"no","targets":["method_input:Ping#/methods/Ping/args/additionalProperties"]},
"group#c548e0bfb9c4a08f0627c703fd67dd0a71906c3b90ccc1c05e0f07942d99436c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"structural_metadata","ip":[20,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c548e0bfb9c4a08f0627c703fd67dd0a71906c3b90ccc1c05e0f07942d99436c","st":[57,930,3],"unstructured":"yes","targets":["method_input:Ping#/methods/Ping/args/properties/plugin_id"]},
"group#31c20ecc78123951bc1acbdae19670694b0817a64b7d5f55b9361faf3eafdf1b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"code_schema","ip":[40,960],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"31c20ecc78123951bc1acbdae19670694b0817a64b7d5f55b9361faf3eafdf1b","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:Ping#/methods/Ping/returns"]},
"group#6489f32b821caba562da458eed12eb746b405a8d1bbbf69fc01db2e195a08023":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"structural_metadata","ip":[40,970],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6489f32b821caba562da458eed12eb746b405a8d1bbbf69fc01db2e195a08023","st":[57,710,3],"unstructured":"yes","targets":["method_result:Ping#/methods/Ping/returns/properties/object_path"]},
"group#d927602770a7ae1de46fce5a7817a3bc7a7ec877f76c4a878bad46f23019c968":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"structural_metadata","ip":[20,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d927602770a7ae1de46fce5a7817a3bc7a7ec877f76c4a878bad46f23019c968","st":[57,920,3],"unstructured":"yes","targets":["method_result:Ping#/methods/Ping/returns/properties/plugin_id"]},
"group#c11d636b884797815fa2d3e48655d40898358456dd7fbe258e75a38a7f26bfaa":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"structural_metadata","ip":[30,980],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"c11d636b884797815fa2d3e48655d40898358456dd7fbe258e75a38a7f26bfaa","st":[26,1000,3],"unstructured":"yes","targets":["method_result:Ping#/methods/Ping/returns/properties/schema_hash"]},
"group#6d4f1d777987ed60a0017544438aff081de308f32dcc7be3532e9bc85db22541":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"code_schema","ip":[40,970],"pii":[170,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6d4f1d777987ed60a0017544438aff081de308f32dcc7be3532e9bc85db22541","st":[65,1000,2],"unstructured":"yes","targets":["method_input:Set#/methods/Set/args"]},
"group#5e98ec0a4513e42e8e7c5ed423e4e8ae7014316080104bfe03fa6c75951e47d4":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"code_schema","ip":[50,950],"pii":[180,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5e98ec0a4513e42e8e7c5ed423e4e8ae7014316080104bfe03fa6c75951e47d4","st":[58,1000,2],"unstructured":"no","targets":["method_input:Set#/methods/Set/args/additionalProperties"]},
"group#e10dd0cd9c344b19d4a2e154c3a8d18d8d9da8bbc1640d3b10d4f671d80bc574":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"code_schema","ip":[20,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e10dd0cd9c344b19d4a2e154c3a8d18d8d9da8bbc1640d3b10d4f671d80bc574","st":[57,370,3],"unstructured":"yes","targets":["method_input:Set#/methods/Set/args/properties/interface_name"]},
"group#34cffa75df385846fdefbac6d7639fcc14aa80385520e73b6cd723f0d28be628":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"code_schema","ip":[20,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"34cffa75df385846fdefbac6d7639fcc14aa80385520e73b6cd723f0d28be628","st":[57,890,3],"unstructured":"yes","targets":["method_input:Set#/methods/Set/args/properties/plugin_id"]},
"group#064ad513443a9753dfae478ccbd5155bc65d396f8cd8cd7756cbc76e62ccbb8e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"code_schema","ip":[20,980],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"064ad513443a9753dfae478ccbd5155bc65d396f8cd8cd7756cbc76e62ccbb8e","st":[5,790,3],"unstructured":"yes","targets":["method_input:Set#/methods/Set/args/properties/property_name"]},
"group#2806b21e5e1c28d54600f3d53369d5c8bacf22c13e92b1ff084ef14774ff5a9d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"structural_metadata","ip":[40,960],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2806b21e5e1c28d54600f3d53369d5c8bacf22c13e92b1ff084ef14774ff5a9d","st":[65,1000,2],"unstructured":"yes","targets":["method_result:Set#/methods/Set/returns"]},
"group#19e4ef20806e1fd7a3a93fd62718532dfa9d072acf97b14433880fbb172f5cfd":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"workflow_operation","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"19e4ef20806e1fd7a3a93fd62718532dfa9d072acf97b14433880fbb172f5cfd","st":[26,1000,3],"unstructured":"yes","targets":["method_result:Set#/methods/Set/returns/properties/event_hash"]},
"group#b067d3d79703576345e2ccc220e4984405217e0a527b9bad4e51f0923dfb33b7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"workflow_operation","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"b067d3d79703576345e2ccc220e4984405217e0a527b9bad4e51f0923dfb33b7","st":[24,360,3],"unstructured":"no","targets":["method_result:Set#/methods/Set/returns/properties/event_id"]},
"group#c9f20262265540e1cfeb03bcb1cf6070987c64399ef5be807ad4cca4271a5fe3":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"workflow_operation","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"c9f20262265540e1cfeb03bcb1cf6070987c64399ef5be807ad4cca4271a5fe3","st":[66,410,3],"unstructured":"yes","targets":["method_result:Set#/methods/Set/returns/properties/method"]},
"group#15d63a28a524a287fb8df4b3225d2c70c85c5205228fb86f321836b4f9853224":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"structural_metadata","ip":[20,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"15d63a28a524a287fb8df4b3225d2c70c85c5205228fb86f321836b4f9853224","st":[57,900,3],"unstructured":"yes","targets":["method_result:Set#/methods/Set/returns/properties/plugin_id"]},
"group#b921b7d2802732f55b089e9b68d8fff2b7bd83c47f8eaf6779fafd7d77d4ae48":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"code_schema","ip":[20,980],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b921b7d2802732f55b089e9b68d8fff2b7bd83c47f8eaf6779fafd7d77d4ae48","st":[5,810,3],"unstructured":"yes","targets":["method_result:Set#/methods/Set/returns/properties/property_name"]}
}"####,
    }
}
// End source-owned Jev field context.
