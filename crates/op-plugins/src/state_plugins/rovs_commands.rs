//! rovs_commands Plugin — Direct OVSDB Command Execution via D-Bus
//!
//! Schema-only plugin defining callable methods for OVSDB operations.
//! The grpc-bridge exposes these as D-Bus objects at `/org/opdbus/v1/plugins/rovs_commands`
//! that can be called directly via zbus/busctl.
//!
//! Per AGENTS.md §4: D-Bus is the ONLY control plane. Methods execute OVSDB transact
//! calls directly through the rovs proxy.
//!
//! Method input types use `schemars::JsonSchema` derive - this is the single
//! source of truth for both JSON Schema (exposed in `PluginSchema.methods.args`)
//! and gRPC proto generation.

use op_state_store::{FieldSchema, FieldType, MethodDecl, PluginSchema, SideEffect};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use simd_json::OwnedValue as Value;
use simd_json::json;
use std::collections::HashMap;

// =============================================================================
// Method input types - single source of truth via schemars
// =============================================================================

/// create_bridge method input
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct CreateBridgeInput {
    /// Name of the bridge to create
    pub bridge_name: String,
    /// Datapath type (e.g. "system", "netdev")
    #[serde(default = "default_datapath_type")]
    pub datapath_type: String,
}

fn default_datapath_type() -> String {
    "system".to_string()
}

/// delete_bridge method input
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DeleteBridgeInput {
    /// Name of the bridge to delete
    pub bridge_name: String,
}

/// add_port method input
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct AddPortInput {
    /// Parent bridge name
    pub bridge_name: String,
    /// Port name to add
    pub port_name: String,
    /// Interface type (e.g. "internal", "system")
    #[serde(default = "default_interface_type")]
    pub interface_type: String,
}

fn default_interface_type() -> String {
    "internal".to_string()
}

/// ensure_internal_port method input
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct EnsureInternalPortInput {
    /// Parent bridge name
    pub bridge_name: String,
    /// Internal interface and port name
    pub port_name: String,
}

/// Result of idempotently ensuring one OVS internal port.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct EnsureInternalPortOutput {
    pub bridge_name: String,
    pub port_name: String,
    pub interface_type: String,
    /// True when a new Port/Interface pair was inserted; false when repaired or already present.
    pub created: bool,
}

/// remove_port method input
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct RemovePortInput {
    /// Bridge name containing the port (optional for backward compat)
    #[serde(default)]
    pub bridge_name: String,
    /// Port name to remove
    pub port_name: String,
}

/// list_ports method input
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ListPortsInput {
    /// Bridge name to query
    pub bridge_name: String,
}

// =============================================================================
// Plugin implementation
// =============================================================================

pub struct RovsCommandsPlugin;

impl Default for RovsCommandsPlugin {
    fn default() -> Self {
        Self::new()
    }
}

impl RovsCommandsPlugin {
    pub fn new() -> Self {
        Self
    }

    pub fn current_state() -> Value {
        simd_json::json!({
            "available": true,
            "schema_version": "1.0.0",
        })
    }

    pub fn schema() -> Option<PluginSchema> {
        Some(rovs_commands_schema())
    }
}

#[async_trait::async_trait]
impl op_state::StatePlugin for RovsCommandsPlugin {
    fn name(&self) -> &str {
        "rovs_commands"
    }

    fn version(&self) -> &str {
        "1.0.0"
    }

    fn schema(&self) -> Option<PluginSchema> {
        Self::schema().map(|schema| {
            schema.subsidiary(|capability| {
                matches!(
                    capability,
                    "cap.network.ovsdb.bridge.list@v1"
                        | "cap.network.ovsdb.db.list@v1"
                        | "cap.network.ovsdb.port.list@v1"
                )
            })
        })
    }

    async fn calculate_diff(
        &self,
        _current: &Value,
        _desired: &Value,
    ) -> anyhow::Result<op_state::StateDiff> {
        Ok(op_state::StateDiff {
            plugin: self.name().to_string(),
            actions: vec![],
            metadata: op_state::DiffMetadata {
                timestamp: chrono::Utc::now().timestamp(),
                current_hash: "schema-only".to_string(),
                desired_hash: "schema-only".to_string(),
            },
        })
    }

    async fn apply_state(
        &self,
        _diff: &op_state::StateDiff,
    ) -> anyhow::Result<op_state::ApplyResult> {
        Ok(op_state::ApplyResult {
            success: true,
            changes_applied: vec![],
            errors: vec![],
            checkpoint: None,
        })
    }

    async fn verify_state(&self, _desired: &Value) -> anyhow::Result<bool> {
        Ok(true)
    }

    async fn create_checkpoint(&self) -> anyhow::Result<op_state::Checkpoint> {
        Ok(op_state::Checkpoint {
            id: uuid::Uuid::new_v4().to_string(),
            plugin: self.name().to_string(),
            timestamp: chrono::Utc::now().timestamp(),
            state_snapshot: simd_json::json!(null),
            backend_checkpoint: None,
        })
    }

    async fn rollback(&self, _checkpoint: &op_state::Checkpoint) -> anyhow::Result<()> {
        Ok(())
    }

    fn capabilities(&self) -> op_state::PluginCapabilities {
        op_state::PluginCapabilities {
            supports_rollback: false,
            supports_checkpoints: false,
            supports_verification: false,
            atomic_operations: false,
        }
    }
}

pub(crate) fn rovs_commands_schema() -> PluginSchema {
    let mut methods = HashMap::new();
    methods.insert(
        "create_bridge".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            CreateBridgeInput,
            super::plugin_scaffold_helpers::AckOutput,
        >(
            "create_bridge",
            SideEffect::Mutation,
            false,
            "cap.network.ovsdb.bridge.create@v1",
            "mut.network.ovsdb.bridge.create@v1",
        ),
    );
    methods.insert(
        "delete_bridge".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            DeleteBridgeInput,
            super::plugin_scaffold_helpers::AckOutput,
        >(
            "delete_bridge",
            SideEffect::Mutation,
            false,
            "cap.network.ovsdb.bridge.delete@v1",
            "mut.network.ovsdb.bridge.delete@v1",
        ),
    );
    methods.insert(
        "add_port".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            AddPortInput,
            super::plugin_scaffold_helpers::AckOutput,
        >(
            "add_port",
            SideEffect::Mutation,
            false,
            "cap.network.ovsdb.port.add@v1",
            "mut.network.ovsdb.port.add@v1",
        ),
    );
    methods.insert(
        "ensure_internal_port".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            EnsureInternalPortInput,
            EnsureInternalPortOutput,
        >(
            "ensure_internal_port",
            SideEffect::Mutation,
            true,
            "cap.network.ovsdb.port.ensure-internal@v1",
            "mut.network.ovsdb.port.ensure-internal@v1",
        ),
    );
    methods.insert(
        "remove_port".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            RemovePortInput,
            super::plugin_scaffold_helpers::AckOutput,
        >(
            "remove_port",
            SideEffect::Mutation,
            false,
            "cap.network.ovsdb.port.delete@v1",
            "mut.network.ovsdb.port.delete@v1",
        ),
    );
    // Use unit type () for methods with no arguments
    methods.insert(
        "list_bridges".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            (),
            super::plugin_scaffold_helpers::AckOutput,
        >(
            "list_bridges",
            SideEffect::Read,
            true,
            "cap.network.ovsdb.bridge.list@v1",
            "obs.network.ovsdb.bridge.list@v1",
        ),
    );
    methods.insert(
        "list_ports".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            ListPortsInput,
            super::plugin_scaffold_helpers::AckOutput,
        >(
            "list_ports",
            SideEffect::Read,
            true,
            "cap.network.ovsdb.port.list@v1",
            "obs.network.ovsdb.port.list@v1",
        ),
    );
    methods.insert(
        "list_dbs".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            (),
            super::plugin_scaffold_helpers::AckOutput,
        >(
            "list_dbs",
            SideEffect::Read,
            true,
            "cap.network.ovsdb.db.list@v1",
            "obs.network.ovsdb.db.list@v1",
        ),
    );

    PluginSchema::builder("rovs_commands")
        .category("network")
        .version("1.0.0")
        .category("network")
        .description("Direct OVSDB command execution methods exposed via D-Bus by grpc-bridge")
        .dependency("net")
        .field(
            "available",
            FieldSchema {
                field_type: FieldType::Boolean,
                required: true,
                description: "Plugin is available".to_string(),
                default: Some(json!(true)),
                example: Some(json!(true)),
                constraints: Vec::new(),
                read_only: true,
                read_only_when: None,
            },
        )
        .field(
            "schema_version",
            FieldSchema {
                field_type: FieldType::String,
                required: false,
                description: "Schema version".to_string(),
                default: Some(json!("1.0.0")),
                example: Some(json!("1.0.0")),
                constraints: Vec::new(),
                read_only: true,
                read_only_when: None,
            },
        )
        .methods(methods)
        .capability(op_state_store::CapabilityDecl {
            id: "cap.network.ovsdb.bridge.create@v1".to_string(),
            description: "Grants: create_bridge.".to_string(),
        })
        .capability(op_state_store::CapabilityDecl {
            id: "cap.network.ovsdb.bridge.delete@v1".to_string(),
            description: "Grants: delete_bridge.".to_string(),
        })
        .capability(op_state_store::CapabilityDecl {
            id: "cap.network.ovsdb.port.add@v1".to_string(),
            description: "Grants: add_port.".to_string(),
        })
        .capability(op_state_store::CapabilityDecl {
            id: "cap.network.ovsdb.port.ensure-internal@v1".to_string(),
            description: "Grants: ensure_internal_port.".to_string(),
        })
        .capability(op_state_store::CapabilityDecl {
            id: "cap.network.ovsdb.port.delete@v1".to_string(),
            description: "Grants: remove_port.".to_string(),
        })
        .capability(op_state_store::CapabilityDecl {
            id: "cap.network.ovsdb.bridge.list@v1".to_string(),
            description: "Grants: list_bridges.".to_string(),
        })
        .capability(op_state_store::CapabilityDecl {
            id: "cap.network.ovsdb.port.list@v1".to_string(),
            description: "Grants: list_ports.".to_string(),
        })
        .capability(op_state_store::CapabilityDecl {
            id: "cap.network.ovsdb.db.list@v1".to_string(),
            description: "Grants: list_dbs.".to_string(),
        })
        .build()
}

inventory::submit! {
    crate::default_registry::PluginReg::new("rovs_commands", |_ctx| std::sync::Arc::new(RovsCommandsPlugin::new()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use simd_json::prelude::*;

    #[test]
    fn internal_port_method_is_typed_and_oscal_authorized() {
        let schema = rovs_commands_schema();
        let method = &schema.methods["ensure_internal_port"];
        assert_eq!(
            method.required_capability.as_deref(),
            Some("cap.network.ovsdb.port.ensure-internal@v1")
        );
        assert_eq!(method.subid, "mut.network.ovsdb.port.ensure-internal@v1");
        assert!(method.idempotent);
        assert_eq!(
            method
                .args
                .get("required")
                .and_then(|v| v.as_array())
                .map(Vec::len),
            Some(2)
        );
        assert!(method.returns.is_some());
    }
}

// Source-owned Jev field context. Candidate classifications require review.
inventory::submit! {
    op_blob::field_context::PluginFieldContexts {
        plugin_id: "rovs_commands",
        contract_sha256: "ab7ea992f8a5c38c4e1ee692700f687df69d015cd9f6133926370bdbed95714f",
        annotations_json: r####"{"version":2,"runs":[{"model":"jev-1.16.0","questions_sha256":"0a5160d4589820c736adc0a1d03bdc002aac6628ec8160ae26670c6a4ffa90a4","date":"2026-12-28","skill_sha256":"47746875d9e855290049bc7e2e3be92950364f37c4ef9f4e469fc1260a60db7c"}],"categories":["identifiers_references","enumerations_sets_choice","devops_cloud_sre"],"types":["name","enum","version"],"restricted_reasons":[],"labels":[
{"run":0,"secret":["no",70,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_input:add_port#/methods/add_port/args"]},
{"run":0,"category":0,"type":[0,980],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:add_port#/methods/add_port/args/properties/bridge_name"]},
{"run":0,"category":1,"type":[1,990],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:add_port#/methods/add_port/args/properties/interface_type"]},
{"run":0,"category":0,"type":[0,920],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:add_port#/methods/add_port/args/properties/port_name"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:create_bridge#/methods/create_bridge/args"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:create_bridge#/methods/create_bridge/args/properties/bridge_name"]},
{"run":0,"category":1,"type":[1,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:create_bridge#/methods/create_bridge/args/properties/datapath_type"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:delete_bridge#/methods/delete_bridge/args"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:delete_bridge#/methods/delete_bridge/args/properties/bridge_name"]},
{"run":0,"secret":["no",50,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:ensure_internal_port#/methods/ensure_internal_port/args"]},
{"run":0,"category":0,"type":[0,990],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:ensure_internal_port#/methods/ensure_internal_port/args/properties/bridge_name"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:ensure_internal_port#/methods/ensure_internal_port/args/properties/port_name"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_input:list_bridges#/methods/list_bridges/args"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_input:list_dbs#/methods/list_dbs/args"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:list_ports#/methods/list_ports/args"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:list_ports#/methods/list_ports/args/properties/bridge_name"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:remove_port#/methods/remove_port/args"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:remove_port#/methods/remove_port/args/properties/bridge_name"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:remove_port#/methods/remove_port/args/properties/port_name"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:add_port#/methods/add_port/returns"]},
{"run":0,"category":1,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:add_port#/methods/add_port/returns/properties/success"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:create_bridge#/methods/create_bridge/returns"]},
{"run":0,"category":1,"type":[1,710],"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:create_bridge#/methods/create_bridge/returns/properties/success"]},
{"run":0,"category":1,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:delete_bridge#/methods/delete_bridge/returns"]},
{"run":0,"category":1,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:delete_bridge#/methods/delete_bridge/returns/properties/success"]},
{"run":0,"secret":["no",40,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:ensure_internal_port#/methods/ensure_internal_port/returns"]},
{"run":0,"category":0,"type":[0,990],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:ensure_internal_port#/methods/ensure_internal_port/returns/properties/bridge_name"]},
{"run":0,"category":1,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:ensure_internal_port#/methods/ensure_internal_port/returns/properties/created"]},
{"run":0,"category":1,"type":[1,990],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:ensure_internal_port#/methods/ensure_internal_port/returns/properties/interface_type"]},
{"run":0,"category":0,"type":[0,890],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:ensure_internal_port#/methods/ensure_internal_port/returns/properties/port_name"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:list_bridges#/methods/list_bridges/returns"]},
{"run":0,"category":1,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:list_bridges#/methods/list_bridges/returns/properties/success"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:list_dbs#/methods/list_dbs/returns"]},
{"run":0,"category":1,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:list_dbs#/methods/list_dbs/returns/properties/success"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:list_ports#/methods/list_ports/returns"]},
{"run":0,"category":1,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:list_ports#/methods/list_ports/returns/properties/success"]},
{"run":0,"category":1,"secret":["no",10,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:remove_port#/methods/remove_port/returns"]},
{"run":0,"category":1,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:remove_port#/methods/remove_port/returns/properties/success"]},
{"run":0,"category":2,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["state#/fields/available"]},
{"run":0,"category":0,"type":[2,990],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/schema_version"]}
]}"####,
    }
}
// End source-owned Jev field context.
