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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"07db4b524de3ed1b00bbac770377a9f73e69ba2e7f62623c993c7852051f425c","unstructured":"yes"} */ /// Name of the bridge to create
    pub bridge_name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"1b3b79ce917803317ef8a3715544d095797175fdd3deaae944c324e220859d34","unstructured":"yes"} */ /// Datapath type (e.g. "system", "netdev")
    #[serde(default = "default_datapath_type")]
    pub datapath_type: String,
}

fn default_datapath_type() -> String {
    "system".to_string()
}

/// delete_bridge method input
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DeleteBridgeInput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"87eba3bd067931bf0f583fd7df7e0853c01aa88ba37e69f50818568408baf468","unstructured":"yes"} */ /// Name of the bridge to delete
    pub bridge_name: String,
}

/// add_port method input
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct AddPortInput {
    /// Parent bridge name
    pub bridge_name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9ad87dbb393289c0d7ab6a7786ff0c2d80804dd3c9eb54dd3b1faf20728ebb93","unstructured":"yes"} */ /// Port name to add
    pub port_name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"74c125bb48bd9719356535608c4cd32a94d7f57a97cfdc0f1e85fbdff97641b6","unstructured":"yes"} */ /// Interface type (e.g. "internal", "system")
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"42477b5db417f07a0dcfc4448232049f020a38418cdfffd7686dd13e757e76af","unstructured":"yes"} */ /// Internal interface and port name
    pub port_name: String,
}

/// Result of idempotently ensuring one OVS internal port.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct EnsureInternalPortOutput {
    pub bridge_name: String,
    pub port_name: String,
    pub interface_type: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"ba0c0e982f4794e4cdd9de3b1ebcd9f4ba050e058dccac0a66e6fe0299ee2123","unstructured":"no"} */ /// True when a new Port/Interface pair was inserted; false when repaired or already present.
    pub created: bool,
}

/// remove_port method input
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct RemovePortInput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"56cb438e6edcdb0bb92652f9c0b61f534aeeb615589f98b695d8c9c10f04b95c","unstructured":"yes"} */ /// Bridge name containing the port (optional for backward compat)
    #[serde(default)]
    pub bridge_name: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_c9bb9571d068eba8b90a4663_structured-v3_1420","chunk_sha256":"d4c3e731f051c4659f4680aeb7bf648386cfb4bd6a31afebfcecbfccca5aab9f","source_sha256":"93f397204db287a3020adcfa7f7b313bad268df56dd2c2d4ece73d8c18b365de","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-172/rev3/json/NIST_SP800-172_rev3_catalog-min.json","version_id":"ver_c9bb9571d068eba8b90a4663"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":980,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"87b56a55d9ffe11d9410a911c3b8541c7bcdce549de8f4d9d0e0eb542a05265e","unstructured":"yes"} */ /// Port name to remove
    pub port_name: String,
}

/// list_ports method input
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ListPortsInput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"79ae9407d4c950b69eb6f39078f551c2916081af2c2cc281ce7b36849d4485ce","unstructured":"yes"} */ /// Bridge name to query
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
"group#07db4b524de3ed1b00bbac770377a9f73e69ba2e7f62623c993c7852051f425c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"07db4b524de3ed1b00bbac770377a9f73e69ba2e7f62623c993c7852051f425c","unstructured":"yes","targets":["method_input:create_bridge#/methods/create_bridge/args/properties/bridge_name"]},
"group#1b3b79ce917803317ef8a3715544d095797175fdd3deaae944c324e220859d34":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"1b3b79ce917803317ef8a3715544d095797175fdd3deaae944c324e220859d34","unstructured":"yes","targets":["method_input:create_bridge#/methods/create_bridge/args/properties/datapath_type"]},
"group#87eba3bd067931bf0f583fd7df7e0853c01aa88ba37e69f50818568408baf468":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"87eba3bd067931bf0f583fd7df7e0853c01aa88ba37e69f50818568408baf468","unstructured":"yes","targets":["method_input:delete_bridge#/methods/delete_bridge/args/properties/bridge_name"]},
"group#9ad87dbb393289c0d7ab6a7786ff0c2d80804dd3c9eb54dd3b1faf20728ebb93":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9ad87dbb393289c0d7ab6a7786ff0c2d80804dd3c9eb54dd3b1faf20728ebb93","unstructured":"yes","targets":["method_input:add_port#/methods/add_port/args/properties/port_name"]},
"group#74c125bb48bd9719356535608c4cd32a94d7f57a97cfdc0f1e85fbdff97641b6":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"74c125bb48bd9719356535608c4cd32a94d7f57a97cfdc0f1e85fbdff97641b6","unstructured":"yes","targets":["method_input:add_port#/methods/add_port/args/properties/interface_type"]},
"group#42477b5db417f07a0dcfc4448232049f020a38418cdfffd7686dd13e757e76af":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"42477b5db417f07a0dcfc4448232049f020a38418cdfffd7686dd13e757e76af","unstructured":"yes","targets":["method_input:ensure_internal_port#/methods/ensure_internal_port/args/properties/port_name"]},
"group#ba0c0e982f4794e4cdd9de3b1ebcd9f4ba050e058dccac0a66e6fe0299ee2123":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"ba0c0e982f4794e4cdd9de3b1ebcd9f4ba050e058dccac0a66e6fe0299ee2123","unstructured":"no","targets":["method_result:ensure_internal_port#/methods/ensure_internal_port/returns/properties/created"]},
"group#56cb438e6edcdb0bb92652f9c0b61f534aeeb615589f98b695d8c9c10f04b95c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"56cb438e6edcdb0bb92652f9c0b61f534aeeb615589f98b695d8c9c10f04b95c","unstructured":"yes","targets":["method_input:remove_port#/methods/remove_port/args/properties/bridge_name"]},
"group#87b56a55d9ffe11d9410a911c3b8541c7bcdce549de8f4d9d0e0eb542a05265e":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_c9bb9571d068eba8b90a4663_structured-v3_1420","chunk_sha256":"d4c3e731f051c4659f4680aeb7bf648386cfb4bd6a31afebfcecbfccca5aab9f","source_sha256":"93f397204db287a3020adcfa7f7b313bad268df56dd2c2d4ece73d8c18b365de","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-172/rev3/json/NIST_SP800-172_rev3_catalog-min.json","version_id":"ver_c9bb9571d068eba8b90a4663"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":980,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"87b56a55d9ffe11d9410a911c3b8541c7bcdce549de8f4d9d0e0eb542a05265e","unstructured":"yes","targets":["method_input:remove_port#/methods/remove_port/args/properties/port_name"]},
"group#79ae9407d4c950b69eb6f39078f551c2916081af2c2cc281ce7b36849d4485ce":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"79ae9407d4c950b69eb6f39078f551c2916081af2c2cc281ce7b36849d4485ce","unstructured":"yes","targets":["method_input:list_ports#/methods/list_ports/args/properties/bridge_name"]},
"group#7b1bccd90394dbaafe1a871c1819157f4a21e72b8d207222b3e1bbf9a2f50bb1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"code_schema","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"7b1bccd90394dbaafe1a871c1819157f4a21e72b8d207222b3e1bbf9a2f50bb1","unstructured":"no","targets":["state#/fields/available"]},
"group#d8a0daa467804bc18c2d3481028f97bd193edda8890147adb3aa73bee1e7ba87":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"structural_metadata","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d8a0daa467804bc18c2d3481028f97bd193edda8890147adb3aa73bee1e7ba87","unstructured":"yes","targets":["state#/fields/schema_version"]},
"group#5cba55429dfe010aef5f4592ca0a82624e8e041b552b65e4c26f41b2c62360f1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5cba55429dfe010aef5f4592ca0a82624e8e041b552b65e4c26f41b2c62360f1","unstructured":"yes","targets":["method_input:add_port#/methods/add_port/args"]},
"group#2239938063ca64e98f5ca3f4ab4d33b4fc4f29129ced064132f7f6866e1d9d9e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2239938063ca64e98f5ca3f4ab4d33b4fc4f29129ced064132f7f6866e1d9d9e","unstructured":"yes","targets":["method_input:add_port#/methods/add_port/args/properties/bridge_name"]},
"group#c68d22e972ea0bd829e83c87255363ec271facfa2921b5f1f7ba9410661d041f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c68d22e972ea0bd829e83c87255363ec271facfa2921b5f1f7ba9410661d041f","unstructured":"unresolved","targets":["method_result:add_port#/methods/add_port/returns"]},
"group#45a9be345dbbe2896b31b5e18f4e0e6877eda83cd67b2a51ce39d7c0e03614e7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"45a9be345dbbe2896b31b5e18f4e0e6877eda83cd67b2a51ce39d7c0e03614e7","unstructured":"no","targets":["method_result:add_port#/methods/add_port/returns/properties/success"]},
"group#98cd30ea6f25032dd542c4afc62cc7e599f987800e0e2e7299f4619bc5158d87":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"98cd30ea6f25032dd542c4afc62cc7e599f987800e0e2e7299f4619bc5158d87","unstructured":"yes","targets":["method_input:create_bridge#/methods/create_bridge/args"]},
"group#62b8a9362f4516fc000af22fedbd41e612a2bb270b2e481ec4b764757a7ed9ad":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"62b8a9362f4516fc000af22fedbd41e612a2bb270b2e481ec4b764757a7ed9ad","unstructured":"unresolved","targets":["method_result:create_bridge#/methods/create_bridge/returns"]},
"group#ba6894fd21605623f3696dcf2245e002c7a9fabf3686d617b16cfdc20a846a1a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"ba6894fd21605623f3696dcf2245e002c7a9fabf3686d617b16cfdc20a846a1a","unstructured":"no","targets":["method_result:create_bridge#/methods/create_bridge/returns/properties/success"]},
"group#3e2acc40f41ae8daccc886fafa459317548fcf63593f2d9b12df4b944ed6d753":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3e2acc40f41ae8daccc886fafa459317548fcf63593f2d9b12df4b944ed6d753","unstructured":"yes","targets":["method_input:delete_bridge#/methods/delete_bridge/args"]},
"group#f798fce094280fbb640c05a01b6a28a5cc3081576ddc45530cc94d5a60c265ae":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f798fce094280fbb640c05a01b6a28a5cc3081576ddc45530cc94d5a60c265ae","unstructured":"unresolved","targets":["method_result:delete_bridge#/methods/delete_bridge/returns"]},
"group#c5f09233ac15bc3531edd1fc2616a75d2d8c9ebe18f12b0f38e6bb168a849092":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"c5f09233ac15bc3531edd1fc2616a75d2d8c9ebe18f12b0f38e6bb168a849092","unstructured":"no","targets":["method_result:delete_bridge#/methods/delete_bridge/returns/properties/success"]},
"group#bf341b3131d2314c9d1272c956473b7b0dbd089a763137294b7a01f1591879ac":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[20,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bf341b3131d2314c9d1272c956473b7b0dbd089a763137294b7a01f1591879ac","unstructured":"yes","targets":["method_input:ensure_internal_port#/methods/ensure_internal_port/args"]},
"group#43f8d9b3270fb800b42ae31490461fe7d16063385abba79b5d456f12247cc9c3":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[20,980],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"43f8d9b3270fb800b42ae31490461fe7d16063385abba79b5d456f12247cc9c3","unstructured":"yes","targets":["method_input:ensure_internal_port#/methods/ensure_internal_port/args/properties/bridge_name"]},
"group#dab25f124d6f38a7bbdc380e7103efacf2575335c09dae1e62f24985aba89f00":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dab25f124d6f38a7bbdc380e7103efacf2575335c09dae1e62f24985aba89f00","unstructured":"yes","targets":["method_result:ensure_internal_port#/methods/ensure_internal_port/returns"]},
"group#26b0789a6819247b62bc73179f668c3dd5cc8bdfa97ebd14fbe211ad30413691":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[20,980],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"26b0789a6819247b62bc73179f668c3dd5cc8bdfa97ebd14fbe211ad30413691","unstructured":"yes","targets":["method_result:ensure_internal_port#/methods/ensure_internal_port/returns/properties/bridge_name"]},
"group#91ae78c801ac13ec7adeac2ca1352abd012ff400ecbc5e02814bcbc597bf3278":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"91ae78c801ac13ec7adeac2ca1352abd012ff400ecbc5e02814bcbc597bf3278","unstructured":"yes","targets":["method_result:ensure_internal_port#/methods/ensure_internal_port/returns/properties/interface_type"]},
"group#a834906ec1c74a2e82d20c89de1b5c23d0b56ab524e75d165a735de945974ee1":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[20,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a834906ec1c74a2e82d20c89de1b5c23d0b56ab524e75d165a735de945974ee1","unstructured":"yes","targets":["method_result:ensure_internal_port#/methods/ensure_internal_port/returns/properties/port_name"]},
"group#e096dda8cfd97fb6b0f1934133e99e662cf1dd70d90d26ce5cd0dfc4bbd41196":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e096dda8cfd97fb6b0f1934133e99e662cf1dd70d90d26ce5cd0dfc4bbd41196","unstructured":"no","targets":["method_input:list_bridges#/methods/list_bridges/args"]},
"group#534b8bd5ee4e2d9618014a90b90f2bf22af4180d9932624f01972f9894e49ae7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"534b8bd5ee4e2d9618014a90b90f2bf22af4180d9932624f01972f9894e49ae7","unstructured":"yes","targets":["method_result:list_bridges#/methods/list_bridges/returns"]},
"group#40943a31d3977f400d138d22e671fb5cbfab1dc0976bd6fecf5a54adbf51769c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"40943a31d3977f400d138d22e671fb5cbfab1dc0976bd6fecf5a54adbf51769c","unstructured":"no","targets":["method_result:list_bridges#/methods/list_bridges/returns/properties/success"]},
"group#a55f900849c997327a114f3e2949376a92d7cb15a4971940ee3999f974a2ea28":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"infrastructure","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a55f900849c997327a114f3e2949376a92d7cb15a4971940ee3999f974a2ea28","unstructured":"yes","targets":["method_input:list_dbs#/methods/list_dbs/args"]},
"group#8d7ecee894043dac54db12629cf81285856c5a03c97d4ac92c7b778ea5c2b0f9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8d7ecee894043dac54db12629cf81285856c5a03c97d4ac92c7b778ea5c2b0f9","unstructured":"yes","targets":["method_result:list_dbs#/methods/list_dbs/returns"]},
"group#1cc03b72f3aab7fa6cb85cf09fe98b96df2ee9eef34df075cd69a19372d0d4ab":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"1cc03b72f3aab7fa6cb85cf09fe98b96df2ee9eef34df075cd69a19372d0d4ab","unstructured":"no","targets":["method_result:list_dbs#/methods/list_dbs/returns/properties/success"]},
"group#9fc6d8cf886f4c5307488b2ff0588523393f8a656543554788434d6dfab73e8c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9fc6d8cf886f4c5307488b2ff0588523393f8a656543554788434d6dfab73e8c","unstructured":"yes","targets":["method_input:list_ports#/methods/list_ports/args"]},
"group#cd7780bfc9fb9c66d0fc7739dc5f88e3d2b145aa3f6271659791cd7a40288040":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"infrastructure","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cd7780bfc9fb9c66d0fc7739dc5f88e3d2b145aa3f6271659791cd7a40288040","unstructured":"yes","targets":["method_result:list_ports#/methods/list_ports/returns"]},
"group#2b83c7d033483ced6dd43363a21111879288921061df7304fb95d09ba62880c4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"2b83c7d033483ced6dd43363a21111879288921061df7304fb95d09ba62880c4","unstructured":"no","targets":["method_result:list_ports#/methods/list_ports/returns/properties/success"]},
"group#00b650ee1cb128ac079594cb166086ce499b67ad5ff8f88621acc13b681de3e5":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"00b650ee1cb128ac079594cb166086ce499b67ad5ff8f88621acc13b681de3e5","unstructured":"yes","targets":["method_input:remove_port#/methods/remove_port/args"]},
"group#b6a7e04008051731b628adc963745806b49bb0aad145759779873a6d447215b2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b6a7e04008051731b628adc963745806b49bb0aad145759779873a6d447215b2","unstructured":"yes","targets":["method_result:remove_port#/methods/remove_port/returns"]},
"group#25c35924a523232ac8917abb44cd1102447845406704aa931185e6d113369d48":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"25c35924a523232ac8917abb44cd1102447845406704aa931185e6d113369d48","unstructured":"no","targets":["method_result:remove_port#/methods/remove_port/returns/properties/success"]}
}"####,
    }
}
// End source-owned Jev field context.
