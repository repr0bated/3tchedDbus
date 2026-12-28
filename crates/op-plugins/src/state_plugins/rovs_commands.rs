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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cb3497d0c94735d69c5bb1a0ea00267763c6965b4765b96b70880a126b4adec2","st":[57,920,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Name of the bridge to create
    pub bridge_name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"8ff4184180446fa3395833af576d1855ab3ccd49f216eb7047a0417ad1918bd4","st":[19,470,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Datapath type (e.g. "system", "netdev")
    #[serde(default = "default_datapath_type")]
    pub datapath_type: String,
}

fn default_datapath_type() -> String {
    "system".to_string()
}

/// delete_bridge method input
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DeleteBridgeInput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"55a470448434c1a46197d7c5af7ba86716830c436766ea59b850fb53878ba107","st":[57,930,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Name of the bridge to delete
    pub bridge_name: String,
}

/// add_port method input
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct AddPortInput {
    /// Parent bridge name
    pub bridge_name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e56139b04080f83fbf6614ad30669f734192b4697d86b3312605583b7d3162d5","st":[57,950,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Port name to add
    pub port_name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"7d81c062df2bb4a7e06d1e2a6ce0efe328652961a78961c5c2cac8c598f98c82","st":[19,890,3],"unstructured":"yes","semantic_type_hint":"enum_discriminator"} */ /// Interface type (e.g. "internal", "system")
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"aff0aeb0b98a93d72fb5b6890ddceba0667450343137d760c11c6bd204b2dedb","st":[57,950,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Internal interface and port name
    pub port_name: String,
}

/// Result of idempotently ensuring one OVS internal port.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct EnsureInternalPortOutput {
    pub bridge_name: String,
    pub port_name: String,
    pub interface_type: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"d738a965bb7a5c1c5f59d80d47141d03220396a1fa4d7021dd176f5e66b46093","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// True when a new Port/Interface pair was inserted; false when repaired or already present.
    pub created: bool,
}

/// remove_port method input
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct RemovePortInput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3f49c345d0aafb4d68c5ddd0a9de61cb0a88ae6f9d291f5aa4dc364a8185026e","st":[57,950,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Bridge name containing the port (optional for backward compat)
    #[serde(default)]
    pub bridge_name: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_c9bb9571d068eba8b90a4663_structured-v3_1420","chunk_sha256":"d4c3e731f051c4659f4680aeb7bf648386cfb4bd6a31afebfcecbfccca5aab9f","source_sha256":"93f397204db287a3020adcfa7f7b313bad268df56dd2c2d4ece73d8c18b365de","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-172/rev3/json/NIST_SP800-172_rev3_catalog-min.json","version_id":"ver_c9bb9571d068eba8b90a4663"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":980,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"5d263d67f32c92fac5856fc0c47b4fc02720287874a31ee3fe186dd972508aaf","st":[57,950,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Port name to remove
    pub port_name: String,
}

/// list_ports method input
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ListPortsInput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8cdcf923a4b32671f83a26b29a70be868da2baf2b1194c4fe6174286ef295f86","st":[57,940,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Bridge name to query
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
"group#cb3497d0c94735d69c5bb1a0ea00267763c6965b4765b96b70880a126b4adec2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cb3497d0c94735d69c5bb1a0ea00267763c6965b4765b96b70880a126b4adec2","st":[57,920,3],"unstructured":"yes","targets":["method_input:create_bridge#/methods/create_bridge/args/properties/bridge_name"]},
"group#8ff4184180446fa3395833af576d1855ab3ccd49f216eb7047a0417ad1918bd4":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"8ff4184180446fa3395833af576d1855ab3ccd49f216eb7047a0417ad1918bd4","st":[19,470,3],"unstructured":"yes","targets":["method_input:create_bridge#/methods/create_bridge/args/properties/datapath_type"]},
"group#55a470448434c1a46197d7c5af7ba86716830c436766ea59b850fb53878ba107":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"55a470448434c1a46197d7c5af7ba86716830c436766ea59b850fb53878ba107","st":[57,930,3],"unstructured":"yes","targets":["method_input:delete_bridge#/methods/delete_bridge/args/properties/bridge_name"]},
"group#e56139b04080f83fbf6614ad30669f734192b4697d86b3312605583b7d3162d5":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e56139b04080f83fbf6614ad30669f734192b4697d86b3312605583b7d3162d5","st":[57,950,3],"unstructured":"yes","targets":["method_input:add_port#/methods/add_port/args/properties/port_name"]},
"group#7d81c062df2bb4a7e06d1e2a6ce0efe328652961a78961c5c2cac8c598f98c82":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"7d81c062df2bb4a7e06d1e2a6ce0efe328652961a78961c5c2cac8c598f98c82","st":[19,890,3],"unstructured":"yes","targets":["method_input:add_port#/methods/add_port/args/properties/interface_type"]},
"group#aff0aeb0b98a93d72fb5b6890ddceba0667450343137d760c11c6bd204b2dedb":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"aff0aeb0b98a93d72fb5b6890ddceba0667450343137d760c11c6bd204b2dedb","st":[57,950,3],"unstructured":"yes","targets":["method_input:ensure_internal_port#/methods/ensure_internal_port/args/properties/port_name"]},
"group#d738a965bb7a5c1c5f59d80d47141d03220396a1fa4d7021dd176f5e66b46093":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"d738a965bb7a5c1c5f59d80d47141d03220396a1fa4d7021dd176f5e66b46093","st":[1,1000,3],"unstructured":"no","targets":["method_result:ensure_internal_port#/methods/ensure_internal_port/returns/properties/created"]},
"group#3f49c345d0aafb4d68c5ddd0a9de61cb0a88ae6f9d291f5aa4dc364a8185026e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3f49c345d0aafb4d68c5ddd0a9de61cb0a88ae6f9d291f5aa4dc364a8185026e","st":[57,950,3],"unstructured":"yes","targets":["method_input:remove_port#/methods/remove_port/args/properties/bridge_name"]},
"group#5d263d67f32c92fac5856fc0c47b4fc02720287874a31ee3fe186dd972508aaf":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_c9bb9571d068eba8b90a4663_structured-v3_1420","chunk_sha256":"d4c3e731f051c4659f4680aeb7bf648386cfb4bd6a31afebfcecbfccca5aab9f","source_sha256":"93f397204db287a3020adcfa7f7b313bad268df56dd2c2d4ece73d8c18b365de","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-172/rev3/json/NIST_SP800-172_rev3_catalog-min.json","version_id":"ver_c9bb9571d068eba8b90a4663"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":980,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"5d263d67f32c92fac5856fc0c47b4fc02720287874a31ee3fe186dd972508aaf","st":[57,950,3],"unstructured":"yes","targets":["method_input:remove_port#/methods/remove_port/args/properties/port_name"]},
"group#8cdcf923a4b32671f83a26b29a70be868da2baf2b1194c4fe6174286ef295f86":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8cdcf923a4b32671f83a26b29a70be868da2baf2b1194c4fe6174286ef295f86","st":[57,940,3],"unstructured":"yes","targets":["method_input:list_ports#/methods/list_ports/args/properties/bridge_name"]},
"group#8358b2cca2a64a6cef8e7ff52726228df1ccb51aa33a575b24a76eafd86890a3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"code_schema","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"8358b2cca2a64a6cef8e7ff52726228df1ccb51aa33a575b24a76eafd86890a3","st":[1,990,3],"unstructured":"no","targets":["state#/fields/available"]},
"group#00428fd6d0a306ba924a6b45512566c0c7cd8f949cddff214c605b0f759c23c9":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"structural_metadata","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"00428fd6d0a306ba924a6b45512566c0c7cd8f949cddff214c605b0f759c23c9","st":[76,1000,3],"unstructured":"yes","targets":["state#/fields/schema_version"]},
"group#a3e761977a67a7fc8cc6556a0303813616b92fc647af0909b34c053cded97cc4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a3e761977a67a7fc8cc6556a0303813616b92fc647af0909b34c053cded97cc4","st":[65,1000,2],"unstructured":"yes","targets":["method_input:add_port#/methods/add_port/args"]},
"group#1dc23bb0c6c757ad7264b070fafd096883acf50127f34c5ab94a8b435e2042bb":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1dc23bb0c6c757ad7264b070fafd096883acf50127f34c5ab94a8b435e2042bb","st":[57,950,3],"unstructured":"yes","targets":["method_input:add_port#/methods/add_port/args/properties/bridge_name"]},
"group#50f11cc44ae0632ec364b1e95fdd8f5c60db28ffe213dc993e6a3aa8dc698535":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"50f11cc44ae0632ec364b1e95fdd8f5c60db28ffe213dc993e6a3aa8dc698535","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:add_port#/methods/add_port/returns"]},
"group#fe6d8462270853e8c753b3f963662ad06c271ce2c213afd97bbbde3ce34ee9de":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"fe6d8462270853e8c753b3f963662ad06c271ce2c213afd97bbbde3ce34ee9de","st":[1,1000,3],"unstructured":"no","targets":["method_result:add_port#/methods/add_port/returns/properties/success"]},
"group#6d5a42c5d614946e36dd309cd0591616e754cc6e4efcc1492341e2bfa947ceb5":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6d5a42c5d614946e36dd309cd0591616e754cc6e4efcc1492341e2bfa947ceb5","st":[65,1000,2],"unstructured":"yes","targets":["method_input:create_bridge#/methods/create_bridge/args"]},
"group#e18569042c864388f10e164ea67db1ddc4a4038c5f283a45d566aaf60507fc66":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e18569042c864388f10e164ea67db1ddc4a4038c5f283a45d566aaf60507fc66","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:create_bridge#/methods/create_bridge/returns"]},
"group#364d511c964a62eccb6784c7ee2016f02ec62824666b4dcf04f3d6c1fc2147a9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"364d511c964a62eccb6784c7ee2016f02ec62824666b4dcf04f3d6c1fc2147a9","st":[1,1000,3],"unstructured":"no","targets":["method_result:create_bridge#/methods/create_bridge/returns/properties/success"]},
"group#56e81e9bbcf7b3ab0613a2353ae60447a2518c09e57fafc769f4f61c7db6142f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"56e81e9bbcf7b3ab0613a2353ae60447a2518c09e57fafc769f4f61c7db6142f","st":[65,1000,2],"unstructured":"yes","targets":["method_input:delete_bridge#/methods/delete_bridge/args"]},
"group#674ba8e08bf4c6d44361a517ae1ecb3c8cef90907faff81a191b46d24ef18c7f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"674ba8e08bf4c6d44361a517ae1ecb3c8cef90907faff81a191b46d24ef18c7f","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:delete_bridge#/methods/delete_bridge/returns"]},
"group#a67210183734b626da462603c29893890d094ae700df0ad0af73ca918c426570":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"a67210183734b626da462603c29893890d094ae700df0ad0af73ca918c426570","st":[1,1000,3],"unstructured":"no","targets":["method_result:delete_bridge#/methods/delete_bridge/returns/properties/success"]},
"group#220f744f58c021096528c260b121bc745b1db1949559bb7545045f6671676abb":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[20,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"220f744f58c021096528c260b121bc745b1db1949559bb7545045f6671676abb","st":[65,1000,2],"unstructured":"yes","targets":["method_input:ensure_internal_port#/methods/ensure_internal_port/args"]},
"group#081fedbaf4f826bef9bf545ac94d397296426dbfe62fc74c0f8ac47a652e1321":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[20,980],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"081fedbaf4f826bef9bf545ac94d397296426dbfe62fc74c0f8ac47a652e1321","st":[57,940,3],"unstructured":"yes","targets":["method_input:ensure_internal_port#/methods/ensure_internal_port/args/properties/bridge_name"]},
"group#6d99a1aee5ba977811069ba6b1fbbb0e6696cbd9defa75b6ca316d124cdb929a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6d99a1aee5ba977811069ba6b1fbbb0e6696cbd9defa75b6ca316d124cdb929a","st":[65,1000,2],"unstructured":"yes","targets":["method_result:ensure_internal_port#/methods/ensure_internal_port/returns"]},
"group#a425945a81134c1ffed8bfa08b275f14b6240c9e1a1ecfedb2545910111eccc7":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[20,980],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a425945a81134c1ffed8bfa08b275f14b6240c9e1a1ecfedb2545910111eccc7","st":[57,920,3],"unstructured":"yes","targets":["method_result:ensure_internal_port#/methods/ensure_internal_port/returns/properties/bridge_name"]},
"group#c84367fa42a010b2e4374245c4ad65921006b1cd2fe79f4d0e2104b0ba033c71":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c84367fa42a010b2e4374245c4ad65921006b1cd2fe79f4d0e2104b0ba033c71","st":[19,730,3],"unstructured":"yes","targets":["method_result:ensure_internal_port#/methods/ensure_internal_port/returns/properties/interface_type"]},
"group#832fb4c1686bea4941c1c6d445e4736048cd8e5a16e66888dca09f83e4c31db2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[20,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"832fb4c1686bea4941c1c6d445e4736048cd8e5a16e66888dca09f83e4c31db2","st":[57,890,3],"unstructured":"yes","targets":["method_result:ensure_internal_port#/methods/ensure_internal_port/returns/properties/port_name"]},
"group#701e622093c1a153b6ad6399924b55afc31c8e76c171d06d7462df26e6523eef":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"701e622093c1a153b6ad6399924b55afc31c8e76c171d06d7462df26e6523eef","st":[40,1000,2],"unstructured":"no","targets":["method_input:list_bridges#/methods/list_bridges/args"]},
"group#bfe7cbde2b1248243865d296779caeb25f58db51d751995bfcfd89a961979dd5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bfe7cbde2b1248243865d296779caeb25f58db51d751995bfcfd89a961979dd5","st":[65,1000,2],"unstructured":"yes","targets":["method_result:list_bridges#/methods/list_bridges/returns"]},
"group#cc6474c5585f3b18321b523b27407a4b969b5bc7e909ea37bed6ec7ff4a10772":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"cc6474c5585f3b18321b523b27407a4b969b5bc7e909ea37bed6ec7ff4a10772","st":[1,1000,3],"unstructured":"no","targets":["method_result:list_bridges#/methods/list_bridges/returns/properties/success"]},
"group#8939e420032beb5f3ced956b01275fa82b8c68f62822a3096b26ff5eda821cc6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"infrastructure","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8939e420032beb5f3ced956b01275fa82b8c68f62822a3096b26ff5eda821cc6","st":[40,1000,2],"unstructured":"yes","targets":["method_input:list_dbs#/methods/list_dbs/args"]},
"group#eabc881b42c1c981d46f4d8d3e9054d9d2e6afe2d660106ca7fe021b056635f0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"eabc881b42c1c981d46f4d8d3e9054d9d2e6afe2d660106ca7fe021b056635f0","st":[65,1000,2],"unstructured":"yes","targets":["method_result:list_dbs#/methods/list_dbs/returns"]},
"group#2872dfe27acecf7a1617f415c6a924fd9b4999d96cdbf8caea8fca1c14d23b64":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"2872dfe27acecf7a1617f415c6a924fd9b4999d96cdbf8caea8fca1c14d23b64","st":[1,1000,3],"unstructured":"no","targets":["method_result:list_dbs#/methods/list_dbs/returns/properties/success"]},
"group#62634faaf025b9a5d5b344cdd7e38272cb2262c98cb3bd5b18c22d178f14d80d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"62634faaf025b9a5d5b344cdd7e38272cb2262c98cb3bd5b18c22d178f14d80d","st":[65,1000,2],"unstructured":"yes","targets":["method_input:list_ports#/methods/list_ports/args"]},
"group#fb01ccc07b126bf2c7e5a3dc60a30849ac6e96b0448c0b5e04835e3bb147913d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"infrastructure","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fb01ccc07b126bf2c7e5a3dc60a30849ac6e96b0448c0b5e04835e3bb147913d","st":[65,1000,2],"unstructured":"yes","targets":["method_result:list_ports#/methods/list_ports/returns"]},
"group#d0839fbab658bbec0dc59eee7d02f2d781edc29a6edff7b8056c5b73dfaf7cac":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"d0839fbab658bbec0dc59eee7d02f2d781edc29a6edff7b8056c5b73dfaf7cac","st":[1,1000,3],"unstructured":"no","targets":["method_result:list_ports#/methods/list_ports/returns/properties/success"]},
"group#38103a1e63629265d369ed02d9b9e37b83162ed096f71536209f79392e62c232":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"38103a1e63629265d369ed02d9b9e37b83162ed096f71536209f79392e62c232","st":[65,1000,2],"unstructured":"yes","targets":["method_input:remove_port#/methods/remove_port/args"]},
"group#5bc7b0e635b79d1ac90b28cfdff1f398dc2c696eea6be56d5f0413ae0bf83e82":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5bc7b0e635b79d1ac90b28cfdff1f398dc2c696eea6be56d5f0413ae0bf83e82","st":[65,1000,2],"unstructured":"yes","targets":["method_result:remove_port#/methods/remove_port/returns"]},
"group#29af45af56045022533a8afc8ed3d1968e8958615712f0e6474f9bc7eac46776":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"29af45af56045022533a8afc8ed3d1968e8958615712f0e6474f9bc7eac46776","st":[1,1000,3],"unstructured":"no","targets":["method_result:remove_port#/methods/remove_port/returns/properties/success"]}
}"####,
    }
}
// End source-owned Jev field context.
