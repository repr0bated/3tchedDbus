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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b6b60de3007e4b87a2fba416e7ab31ff43e74cb91d9c2e1a61ea0979e7ccc7e9","st":[57,920,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Name of the bridge to create
    pub bridge_name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"119f595fe3cdb4e8c51c93b9af4735e3399e34a7e70b5f252cf3d9b75f79ce68","st":[19,470,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Datapath type (e.g. "system", "netdev")
    #[serde(default = "default_datapath_type")]
    pub datapath_type: String,
}

fn default_datapath_type() -> String {
    "system".to_string()
}

/// delete_bridge method input
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DeleteBridgeInput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3c894e2a6eb456c931bb30aa6aebd0e028fc6c32467d923d11a400a9257ad291","st":[57,930,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Name of the bridge to delete
    pub bridge_name: String,
}

/// add_port method input
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct AddPortInput {
    /// Parent bridge name
    pub bridge_name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b41465622b87e1ff738030c1d75ead8120364d6a564592e61e9c44e31208ae12","st":[57,950,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Port name to add
    pub port_name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"9dce56a09264144b6f4c1089085c0e2b798897d9b4bf2a1493bac7452ad117ef","st":[19,890,3],"unstructured":"yes","semantic_type_hint":"enum_discriminator"} */ /// Interface type (e.g. "internal", "system")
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"60cdd1655569edc13bb90a6fee0c03efc1827ec6b9367d26c7c862f1cac65b67","st":[57,950,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Internal interface and port name
    pub port_name: String,
}

/// Result of idempotently ensuring one OVS internal port.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct EnsureInternalPortOutput {
    pub bridge_name: String,
    pub port_name: String,
    pub interface_type: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"7e3376657d0b749e1130e2a7ad00847d154de2cb9c78a07b6c467f8b7f08f2e6","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// True when a new Port/Interface pair was inserted; false when repaired or already present.
    pub created: bool,
}

/// remove_port method input
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct RemovePortInput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"233960efb7366eb5cad2bd730ce88a5891c7c582fda9e075114d7eb452d84002","st":[57,950,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Bridge name containing the port (optional for backward compat)
    #[serde(default)]
    pub bridge_name: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_c9bb9571d068eba8b90a4663_structured-v3_1420","chunk_sha256":"d4c3e731f051c4659f4680aeb7bf648386cfb4bd6a31afebfcecbfccca5aab9f","source_sha256":"93f397204db287a3020adcfa7f7b313bad268df56dd2c2d4ece73d8c18b365de","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-172/rev3/json/NIST_SP800-172_rev3_catalog-min.json","version_id":"ver_c9bb9571d068eba8b90a4663"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":980,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"f4dfd64a5ac7b87352dbf730682b8231d25c3b9a0c7cf77738ba9ec5cf3ca0e2","st":[57,950,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Port name to remove
    pub port_name: String,
}

/// list_ports method input
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ListPortsInput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3cca0bb4c8e79f7f5116bec6eabb2f40381194e3677654a477babb4864cd5665","st":[57,940,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Bridge name to query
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
        annotations_json: r####"{
"group#b6b60de3007e4b87a2fba416e7ab31ff43e74cb91d9c2e1a61ea0979e7ccc7e9":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b6b60de3007e4b87a2fba416e7ab31ff43e74cb91d9c2e1a61ea0979e7ccc7e9","st":[57,920,3],"unstructured":"yes","targets":["method_input:create_bridge#/methods/create_bridge/args/properties/bridge_name"]},
"group#119f595fe3cdb4e8c51c93b9af4735e3399e34a7e70b5f252cf3d9b75f79ce68":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"119f595fe3cdb4e8c51c93b9af4735e3399e34a7e70b5f252cf3d9b75f79ce68","st":[19,470,3],"unstructured":"yes","targets":["method_input:create_bridge#/methods/create_bridge/args/properties/datapath_type"]},
"group#3c894e2a6eb456c931bb30aa6aebd0e028fc6c32467d923d11a400a9257ad291":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3c894e2a6eb456c931bb30aa6aebd0e028fc6c32467d923d11a400a9257ad291","st":[57,930,3],"unstructured":"yes","targets":["method_input:delete_bridge#/methods/delete_bridge/args/properties/bridge_name"]},
"group#b41465622b87e1ff738030c1d75ead8120364d6a564592e61e9c44e31208ae12":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b41465622b87e1ff738030c1d75ead8120364d6a564592e61e9c44e31208ae12","st":[57,950,3],"unstructured":"yes","targets":["method_input:add_port#/methods/add_port/args/properties/port_name"]},
"group#9dce56a09264144b6f4c1089085c0e2b798897d9b4bf2a1493bac7452ad117ef":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"9dce56a09264144b6f4c1089085c0e2b798897d9b4bf2a1493bac7452ad117ef","st":[19,890,3],"unstructured":"yes","targets":["method_input:add_port#/methods/add_port/args/properties/interface_type"]},
"group#60cdd1655569edc13bb90a6fee0c03efc1827ec6b9367d26c7c862f1cac65b67":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"60cdd1655569edc13bb90a6fee0c03efc1827ec6b9367d26c7c862f1cac65b67","st":[57,950,3],"unstructured":"yes","targets":["method_input:ensure_internal_port#/methods/ensure_internal_port/args/properties/port_name"]},
"group#7e3376657d0b749e1130e2a7ad00847d154de2cb9c78a07b6c467f8b7f08f2e6":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"7e3376657d0b749e1130e2a7ad00847d154de2cb9c78a07b6c467f8b7f08f2e6","st":[1,1000,3],"unstructured":"no","targets":["method_result:ensure_internal_port#/methods/ensure_internal_port/returns/properties/created"]},
"group#233960efb7366eb5cad2bd730ce88a5891c7c582fda9e075114d7eb452d84002":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"233960efb7366eb5cad2bd730ce88a5891c7c582fda9e075114d7eb452d84002","st":[57,950,3],"unstructured":"yes","targets":["method_input:remove_port#/methods/remove_port/args/properties/bridge_name"]},
"group#f4dfd64a5ac7b87352dbf730682b8231d25c3b9a0c7cf77738ba9ec5cf3ca0e2":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_c9bb9571d068eba8b90a4663_structured-v3_1420","chunk_sha256":"d4c3e731f051c4659f4680aeb7bf648386cfb4bd6a31afebfcecbfccca5aab9f","source_sha256":"93f397204db287a3020adcfa7f7b313bad268df56dd2c2d4ece73d8c18b365de","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-172/rev3/json/NIST_SP800-172_rev3_catalog-min.json","version_id":"ver_c9bb9571d068eba8b90a4663"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":980,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"f4dfd64a5ac7b87352dbf730682b8231d25c3b9a0c7cf77738ba9ec5cf3ca0e2","st":[57,950,3],"unstructured":"yes","targets":["method_input:remove_port#/methods/remove_port/args/properties/port_name"]},
"group#3cca0bb4c8e79f7f5116bec6eabb2f40381194e3677654a477babb4864cd5665":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3cca0bb4c8e79f7f5116bec6eabb2f40381194e3677654a477babb4864cd5665","st":[57,940,3],"unstructured":"yes","targets":["method_input:list_ports#/methods/list_ports/args/properties/bridge_name"]},
"group#4b7081eedba6826b8902a75cdbdcc781f5c1b3f0c8e58d437638b87c7849b03e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"code_schema","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"4b7081eedba6826b8902a75cdbdcc781f5c1b3f0c8e58d437638b87c7849b03e","st":[1,990,3],"unstructured":"no","targets":["state#/fields/available"]},
"group#14adbd5c57a34f67df4e16d04b3dba2cf47ac3a65200e81b93819d4a3ec578a7":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"structural_metadata","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"14adbd5c57a34f67df4e16d04b3dba2cf47ac3a65200e81b93819d4a3ec578a7","st":[76,1000,3],"unstructured":"yes","targets":["state#/fields/schema_version"]},
"group#63369149316d7cfb17464c51fbc59055a365b8c153aec945119cf8fd8b4b0d08":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"63369149316d7cfb17464c51fbc59055a365b8c153aec945119cf8fd8b4b0d08","st":[65,1000,2],"unstructured":"yes","targets":["method_input:add_port#/methods/add_port/args"]},
"group#5d80b89c1dbd59fe6786589572a4dad3b583d8018b3e43ec68be8f2c64a780c3":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5d80b89c1dbd59fe6786589572a4dad3b583d8018b3e43ec68be8f2c64a780c3","st":[57,950,3],"unstructured":"yes","targets":["method_input:add_port#/methods/add_port/args/properties/bridge_name"]},
"group#281c9c918c7ebaceb70af28390fcb750e226b8ff7d0030f675a48b502404f52b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"281c9c918c7ebaceb70af28390fcb750e226b8ff7d0030f675a48b502404f52b","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:add_port#/methods/add_port/returns"]},
"group#59179eabaaa00bb2bc63bec7dab280447c34c086f44814922c2305c70b87518c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"59179eabaaa00bb2bc63bec7dab280447c34c086f44814922c2305c70b87518c","st":[1,1000,3],"unstructured":"no","targets":["method_result:add_port#/methods/add_port/returns/properties/success"]},
"group#5c2c4b602901f6771e8bfc41073fff9c79713c361908351b3db1faf68e807a8f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5c2c4b602901f6771e8bfc41073fff9c79713c361908351b3db1faf68e807a8f","st":[65,1000,2],"unstructured":"yes","targets":["method_input:create_bridge#/methods/create_bridge/args"]},
"group#73a31c361dd3a62cd5754e131c0be30de6c1f8d36ceeb59e0cf7ed516bef4686":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"73a31c361dd3a62cd5754e131c0be30de6c1f8d36ceeb59e0cf7ed516bef4686","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:create_bridge#/methods/create_bridge/returns"]},
"group#4277b0ea5b00b767f9d0b26ba406dda4d006a7292f2b0c3531d64f1013176631":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"4277b0ea5b00b767f9d0b26ba406dda4d006a7292f2b0c3531d64f1013176631","st":[1,1000,3],"unstructured":"no","targets":["method_result:create_bridge#/methods/create_bridge/returns/properties/success"]},
"group#c7355f3de449f25c03b71fb43e9f17b73c131bef085dc53cb7b3f83fdfb32f3e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c7355f3de449f25c03b71fb43e9f17b73c131bef085dc53cb7b3f83fdfb32f3e","st":[65,1000,2],"unstructured":"yes","targets":["method_input:delete_bridge#/methods/delete_bridge/args"]},
"group#3471baa743d06a66c46ac1ac38bbf5a20b105fb88355d559bab23ff2064ce342":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3471baa743d06a66c46ac1ac38bbf5a20b105fb88355d559bab23ff2064ce342","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:delete_bridge#/methods/delete_bridge/returns"]},
"group#cf61e1ae80a440727ff0344d46720d7ae8f99db4402f532b31e44be579313ad0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"cf61e1ae80a440727ff0344d46720d7ae8f99db4402f532b31e44be579313ad0","st":[1,1000,3],"unstructured":"no","targets":["method_result:delete_bridge#/methods/delete_bridge/returns/properties/success"]},
"group#31e8b2b13111097b4df7c9dd4a41ab51e5dabbd40bdd0d9fb253bdbd1303bc44":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[20,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"31e8b2b13111097b4df7c9dd4a41ab51e5dabbd40bdd0d9fb253bdbd1303bc44","st":[65,1000,2],"unstructured":"yes","targets":["method_input:ensure_internal_port#/methods/ensure_internal_port/args"]},
"group#19c720433cb4f18ddc6db9fb1c7ede9a21c7d65f8d55c32f6adb5232e297bad6":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[20,980],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"19c720433cb4f18ddc6db9fb1c7ede9a21c7d65f8d55c32f6adb5232e297bad6","st":[57,940,3],"unstructured":"yes","targets":["method_input:ensure_internal_port#/methods/ensure_internal_port/args/properties/bridge_name"]},
"group#a13468b34efc51b9b9887eb434b43086942a750af0b39e3b3197665b7d0e9b9c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a13468b34efc51b9b9887eb434b43086942a750af0b39e3b3197665b7d0e9b9c","st":[65,1000,2],"unstructured":"yes","targets":["method_result:ensure_internal_port#/methods/ensure_internal_port/returns"]},
"group#2c5ccc2631b6db97542f2e81326844529c7c241bf5c97ca4da1ab988a6225f06":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[20,980],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2c5ccc2631b6db97542f2e81326844529c7c241bf5c97ca4da1ab988a6225f06","st":[57,920,3],"unstructured":"yes","targets":["method_result:ensure_internal_port#/methods/ensure_internal_port/returns/properties/bridge_name"]},
"group#e0546b1010791049573300432ff1b54015ee78eb295fc1fa6946166364db1582":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e0546b1010791049573300432ff1b54015ee78eb295fc1fa6946166364db1582","st":[19,730,3],"unstructured":"yes","targets":["method_result:ensure_internal_port#/methods/ensure_internal_port/returns/properties/interface_type"]},
"group#586c90d84ca3a8c5300d8413a49c6b4d4f6c3cb7835bfaf6aa039eae34dacde9":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[20,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"586c90d84ca3a8c5300d8413a49c6b4d4f6c3cb7835bfaf6aa039eae34dacde9","st":[57,890,3],"unstructured":"yes","targets":["method_result:ensure_internal_port#/methods/ensure_internal_port/returns/properties/port_name"]},
"group#3650f6b4cdada813cf56fc8f57555faffbef1b3703f3b2a22f1d8e5a4ef3f6fd":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3650f6b4cdada813cf56fc8f57555faffbef1b3703f3b2a22f1d8e5a4ef3f6fd","st":[40,1000,2],"unstructured":"no","targets":["method_input:list_bridges#/methods/list_bridges/args"]},
"group#2d1370bf6bf3a6661de9cad42d58a241553c53960373ce4c463257f1e569264f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2d1370bf6bf3a6661de9cad42d58a241553c53960373ce4c463257f1e569264f","st":[65,1000,2],"unstructured":"yes","targets":["method_result:list_bridges#/methods/list_bridges/returns"]},
"group#5c34849420c0bb244c44b53c614aabe4dfca517d3268522181f039f702ed63ed":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"5c34849420c0bb244c44b53c614aabe4dfca517d3268522181f039f702ed63ed","st":[1,1000,3],"unstructured":"no","targets":["method_result:list_bridges#/methods/list_bridges/returns/properties/success"]},
"group#71ae645d23de7d92db2ef96a76b3c8b98f5c3d79025b47862c3a14b46e952e2d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"infrastructure","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"71ae645d23de7d92db2ef96a76b3c8b98f5c3d79025b47862c3a14b46e952e2d","st":[40,1000,2],"unstructured":"yes","targets":["method_input:list_dbs#/methods/list_dbs/args"]},
"group#6984faed45542d85c0ee10d03f0757f3f39ca7013cebd29d3cf89dc26a6516b4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6984faed45542d85c0ee10d03f0757f3f39ca7013cebd29d3cf89dc26a6516b4","st":[65,1000,2],"unstructured":"yes","targets":["method_result:list_dbs#/methods/list_dbs/returns"]},
"group#32b136eb2a2932ef29a4fc47767148d7317b6282f013f798deda9c4550f781da":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"32b136eb2a2932ef29a4fc47767148d7317b6282f013f798deda9c4550f781da","st":[1,1000,3],"unstructured":"no","targets":["method_result:list_dbs#/methods/list_dbs/returns/properties/success"]},
"group#51362715c79d567ddd8f850fcb81017f7ba974fe1da4d3e4be9890def2f14216":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"51362715c79d567ddd8f850fcb81017f7ba974fe1da4d3e4be9890def2f14216","st":[65,1000,2],"unstructured":"yes","targets":["method_input:list_ports#/methods/list_ports/args"]},
"group#65acdcc3ac66211cc4fbbfdb66da6297e1ce5bf87fd4baf324b86b8bf611f746":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"infrastructure","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"65acdcc3ac66211cc4fbbfdb66da6297e1ce5bf87fd4baf324b86b8bf611f746","st":[65,1000,2],"unstructured":"yes","targets":["method_result:list_ports#/methods/list_ports/returns"]},
"group#808899407a156fc62a417465a250c7cf0839964f23fa372fe885c7ad48e59696":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"808899407a156fc62a417465a250c7cf0839964f23fa372fe885c7ad48e59696","st":[1,1000,3],"unstructured":"no","targets":["method_result:list_ports#/methods/list_ports/returns/properties/success"]},
"group#56b83b04ca926caa360a5d9bc05e10796f9391f720782af1dec0d8395366d0db":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"56b83b04ca926caa360a5d9bc05e10796f9391f720782af1dec0d8395366d0db","st":[65,1000,2],"unstructured":"yes","targets":["method_input:remove_port#/methods/remove_port/args"]},
"group#6480bf3bb8c73291f23b845b3a329951461ceec4b494b5f60079ff4319bc11e7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6480bf3bb8c73291f23b845b3a329951461ceec4b494b5f60079ff4319bc11e7","st":[65,1000,2],"unstructured":"yes","targets":["method_result:remove_port#/methods/remove_port/returns"]},
"group#e449609b17faebfd68de8ac947fb665ab2b872c9b87cdbec9441bb3dd8e57be4":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"e449609b17faebfd68de8ac947fb665ab2b872c9b87cdbec9441bb3dd8e57be4","st":[1,1000,3],"unstructured":"no","targets":["method_result:remove_port#/methods/remove_port/returns/properties/success"]}
}"####,
    }
}
// End source-owned Jev field context.
