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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dd14fbabc54a24a7708a91ba4b8e5f94d141c1166ec1bf7b6a4b7604b7a638ef","unstructured":"yes"} */ /// Name of the bridge to create
    pub bridge_name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"68f599398f7d3ff19d2145bd495dad34dc36df5a1e74b859eb8e6826fe09cd88","unstructured":"yes"} */ /// Datapath type (e.g. "system", "netdev")
    #[serde(default = "default_datapath_type")]
    pub datapath_type: String,
}

fn default_datapath_type() -> String {
    "system".to_string()
}

/// delete_bridge method input
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DeleteBridgeInput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"642a6b92e4bf2a0f759776ecbc3267db376112ee6a9dca678303834abcef6814","unstructured":"yes"} */ /// Name of the bridge to delete
    pub bridge_name: String,
}

/// add_port method input
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct AddPortInput {
    /// Parent bridge name
    pub bridge_name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0c4bd0950c987ddd9a90cda8dae075708791e6a8b1b897a19e656ae273c1923a","unstructured":"yes"} */ /// Port name to add
    pub port_name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"96b4dbb1e68bfbc0346c1cfe3f91b5de11f9b98704a6c0f298ad4176e0db65d3","unstructured":"yes"} */ /// Interface type (e.g. "internal", "system")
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ed79386231f811290b0c3f3098b6df58daf8435bc4696b5eb78d94a85a902d4c","unstructured":"yes"} */ /// Internal interface and port name
    pub port_name: String,
}

/// Result of idempotently ensuring one OVS internal port.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct EnsureInternalPortOutput {
    pub bridge_name: String,
    pub port_name: String,
    pub interface_type: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"d71130f0f85e2754a9231ddd02ec150b4fa144311a6f9b7adc865055f16ed651","unstructured":"no"} */ /// True when a new Port/Interface pair was inserted; false when repaired or already present.
    pub created: bool,
}

/// remove_port method input
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct RemovePortInput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1c7614a9c5e7fb5141fb2118665ff6f6318337bc853a76897811f6579bfbf3d6","unstructured":"yes"} */ /// Bridge name containing the port (optional for backward compat)
    #[serde(default)]
    pub bridge_name: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_c9bb9571d068eba8b90a4663_structured-v3_1420","chunk_sha256":"d4c3e731f051c4659f4680aeb7bf648386cfb4bd6a31afebfcecbfccca5aab9f","source_sha256":"93f397204db287a3020adcfa7f7b313bad268df56dd2c2d4ece73d8c18b365de","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-172/rev3/json/NIST_SP800-172_rev3_catalog-min.json","version_id":"ver_c9bb9571d068eba8b90a4663"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"bd318eb0f9e489c3d266dde01533fff25c6194d5a23d2ccf5ea3bafe27705b30","unstructured":"yes"} */ /// Port name to remove
    pub port_name: String,
}

/// list_ports method input
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ListPortsInput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"58d9a875741c99f730b15538e09b03ac2b70dec9fac09ee93cbf603f7a096cb8","unstructured":"yes"} */ /// Bridge name to query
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
"group#dd14fbabc54a24a7708a91ba4b8e5f94d141c1166ec1bf7b6a4b7604b7a638ef":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dd14fbabc54a24a7708a91ba4b8e5f94d141c1166ec1bf7b6a4b7604b7a638ef","unstructured":"yes","targets":["method_input:create_bridge#/methods/create_bridge/args/properties/bridge_name"]},
"group#68f599398f7d3ff19d2145bd495dad34dc36df5a1e74b859eb8e6826fe09cd88":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"68f599398f7d3ff19d2145bd495dad34dc36df5a1e74b859eb8e6826fe09cd88","unstructured":"yes","targets":["method_input:create_bridge#/methods/create_bridge/args/properties/datapath_type"]},
"group#642a6b92e4bf2a0f759776ecbc3267db376112ee6a9dca678303834abcef6814":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"642a6b92e4bf2a0f759776ecbc3267db376112ee6a9dca678303834abcef6814","unstructured":"yes","targets":["method_input:delete_bridge#/methods/delete_bridge/args/properties/bridge_name"]},
"group#0c4bd0950c987ddd9a90cda8dae075708791e6a8b1b897a19e656ae273c1923a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0c4bd0950c987ddd9a90cda8dae075708791e6a8b1b897a19e656ae273c1923a","unstructured":"yes","targets":["method_input:add_port#/methods/add_port/args/properties/port_name"]},
"group#96b4dbb1e68bfbc0346c1cfe3f91b5de11f9b98704a6c0f298ad4176e0db65d3":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"96b4dbb1e68bfbc0346c1cfe3f91b5de11f9b98704a6c0f298ad4176e0db65d3","unstructured":"yes","targets":["method_input:add_port#/methods/add_port/args/properties/interface_type"]},
"group#ed79386231f811290b0c3f3098b6df58daf8435bc4696b5eb78d94a85a902d4c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ed79386231f811290b0c3f3098b6df58daf8435bc4696b5eb78d94a85a902d4c","unstructured":"yes","targets":["method_input:ensure_internal_port#/methods/ensure_internal_port/args/properties/port_name"]},
"group#d71130f0f85e2754a9231ddd02ec150b4fa144311a6f9b7adc865055f16ed651":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"d71130f0f85e2754a9231ddd02ec150b4fa144311a6f9b7adc865055f16ed651","unstructured":"no","targets":["method_result:ensure_internal_port#/methods/ensure_internal_port/returns/properties/created"]},
"group#1c7614a9c5e7fb5141fb2118665ff6f6318337bc853a76897811f6579bfbf3d6":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1c7614a9c5e7fb5141fb2118665ff6f6318337bc853a76897811f6579bfbf3d6","unstructured":"yes","targets":["method_input:remove_port#/methods/remove_port/args/properties/bridge_name"]},
"group#bd318eb0f9e489c3d266dde01533fff25c6194d5a23d2ccf5ea3bafe27705b30":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_c9bb9571d068eba8b90a4663_structured-v3_1420","chunk_sha256":"d4c3e731f051c4659f4680aeb7bf648386cfb4bd6a31afebfcecbfccca5aab9f","source_sha256":"93f397204db287a3020adcfa7f7b313bad268df56dd2c2d4ece73d8c18b365de","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-172/rev3/json/NIST_SP800-172_rev3_catalog-min.json","version_id":"ver_c9bb9571d068eba8b90a4663"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"bd318eb0f9e489c3d266dde01533fff25c6194d5a23d2ccf5ea3bafe27705b30","unstructured":"yes","targets":["method_input:remove_port#/methods/remove_port/args/properties/port_name"]},
"group#58d9a875741c99f730b15538e09b03ac2b70dec9fac09ee93cbf603f7a096cb8":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"58d9a875741c99f730b15538e09b03ac2b70dec9fac09ee93cbf603f7a096cb8","unstructured":"yes","targets":["method_input:list_ports#/methods/list_ports/args/properties/bridge_name"]},
"group#0f8c989be15f36cf17f08386b9f49807abcb66d0d7d0a438f5f87f30c9a106c0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"0f8c989be15f36cf17f08386b9f49807abcb66d0d7d0a438f5f87f30c9a106c0","unstructured":"no","targets":["state#/fields/available"]},
"group#6a4e269d0293af7860455aeeb199aa20b93c91b057bdded6f54980b030c5aef1":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6a4e269d0293af7860455aeeb199aa20b93c91b057bdded6f54980b030c5aef1","unstructured":"yes","targets":["state#/fields/schema_version"]},
"group#83f9915e4a61f3da17624579549dbd065c3096b637baff5379cc995c2453b860":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"83f9915e4a61f3da17624579549dbd065c3096b637baff5379cc995c2453b860","unstructured":"yes","targets":["method_input:add_port#/methods/add_port/args"]},
"group#403f497100f4de5ed3268325217966ce4b52e8c2351684d893f9102b64c92b0d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"403f497100f4de5ed3268325217966ce4b52e8c2351684d893f9102b64c92b0d","unstructured":"yes","targets":["method_input:add_port#/methods/add_port/args/properties/bridge_name"]},
"group#546a63265f05d7a1d696f01b25921dc559d17ca934e130511e13de9af4d4c4df":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"546a63265f05d7a1d696f01b25921dc559d17ca934e130511e13de9af4d4c4df","unstructured":"unresolved","targets":["method_result:add_port#/methods/add_port/returns"]},
"group#b55d89d585135664336c7c35759f8c1cbe6986d499d79d5303c51401b8eec2ba":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"b55d89d585135664336c7c35759f8c1cbe6986d499d79d5303c51401b8eec2ba","unstructured":"no","targets":["method_result:add_port#/methods/add_port/returns/properties/success"]},
"group#b67d11e20d1ffc97c4bdfc662d05ecbb1108ae715be4be91bb1f5750d2d89db5":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b67d11e20d1ffc97c4bdfc662d05ecbb1108ae715be4be91bb1f5750d2d89db5","unstructured":"yes","targets":["method_input:create_bridge#/methods/create_bridge/args"]},
"group#500142a74f918d9b8399fdc528793e9ba61268bcd9755fcbe323a1db4b1a33c8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"500142a74f918d9b8399fdc528793e9ba61268bcd9755fcbe323a1db4b1a33c8","unstructured":"unresolved","targets":["method_result:create_bridge#/methods/create_bridge/returns"]},
"group#9ed5737c6e89135df0c42b001bbfefa5f5e5ac08c4fdfe58ea39cfe6f0f967f8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"9ed5737c6e89135df0c42b001bbfefa5f5e5ac08c4fdfe58ea39cfe6f0f967f8","unstructured":"no","targets":["method_result:create_bridge#/methods/create_bridge/returns/properties/success"]},
"group#6d86f55eed5e33bd78bd2b31de8b23badd9fd7ac70dac5829d93e907ace85f8f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6d86f55eed5e33bd78bd2b31de8b23badd9fd7ac70dac5829d93e907ace85f8f","unstructured":"yes","targets":["method_input:delete_bridge#/methods/delete_bridge/args"]},
"group#b3c507041c0287968303f086aa0df46c464bec500d91d73e507dc2a8b69f7448":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b3c507041c0287968303f086aa0df46c464bec500d91d73e507dc2a8b69f7448","unstructured":"unresolved","targets":["method_result:delete_bridge#/methods/delete_bridge/returns"]},
"group#24cf5fbffb65b204ed09cb9c9716969b5ef7d4c96558c826d0b8a6c87a249836":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"24cf5fbffb65b204ed09cb9c9716969b5ef7d4c96558c826d0b8a6c87a249836","unstructured":"no","targets":["method_result:delete_bridge#/methods/delete_bridge/returns/properties/success"]},
"group#5cfd3cfb6c1c8d4b2a4a3ff9c7cdadfa7279c3ab51f27b99a9164696464f9b75":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5cfd3cfb6c1c8d4b2a4a3ff9c7cdadfa7279c3ab51f27b99a9164696464f9b75","unstructured":"yes","targets":["method_input:ensure_internal_port#/methods/ensure_internal_port/args"]},
"group#e32af7c05a7e9555693603635b164cce7796fed52208b3884ea6fab8ee27f4db":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e32af7c05a7e9555693603635b164cce7796fed52208b3884ea6fab8ee27f4db","unstructured":"yes","targets":["method_input:ensure_internal_port#/methods/ensure_internal_port/args/properties/bridge_name"]},
"group#c79452c94d7c67fc9fab483d73affe816e461df3f50f1588a23da7fe80b874fb":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c79452c94d7c67fc9fab483d73affe816e461df3f50f1588a23da7fe80b874fb","unstructured":"yes","targets":["method_result:ensure_internal_port#/methods/ensure_internal_port/returns"]},
"group#bae694aab4604c93915011edc557622dd1a21c5e7da3626f2c558fcb4a90f951":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bae694aab4604c93915011edc557622dd1a21c5e7da3626f2c558fcb4a90f951","unstructured":"yes","targets":["method_result:ensure_internal_port#/methods/ensure_internal_port/returns/properties/bridge_name"]},
"group#a6f83773a7be005fd00758abe95b049733b9acfc6c6e4fca1c37e88ecc6e9ccc":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a6f83773a7be005fd00758abe95b049733b9acfc6c6e4fca1c37e88ecc6e9ccc","unstructured":"yes","targets":["method_result:ensure_internal_port#/methods/ensure_internal_port/returns/properties/interface_type"]},
"group#72ea16d8c0295aabb84ffc82feadc0854d736ec98efe3473991bbf565c81d609":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"72ea16d8c0295aabb84ffc82feadc0854d736ec98efe3473991bbf565c81d609","unstructured":"yes","targets":["method_result:ensure_internal_port#/methods/ensure_internal_port/returns/properties/port_name"]},
"group#af7a5c71f6e7a383fe4087e4e71690437b30d3b52fe23e9c3367ce51b5edd08b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"af7a5c71f6e7a383fe4087e4e71690437b30d3b52fe23e9c3367ce51b5edd08b","unstructured":"no","targets":["method_input:list_bridges#/methods/list_bridges/args"]},
"group#ea11bfabc010e2a615cea3feeecc58a270be1e460f0684eb40b8a8b16fafd31f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ea11bfabc010e2a615cea3feeecc58a270be1e460f0684eb40b8a8b16fafd31f","unstructured":"yes","targets":["method_result:list_bridges#/methods/list_bridges/returns"]},
"group#69a00cc92f48867376187c4cccbaf1ae1ec0a28463427a6ee58d93c4456c27ab":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"69a00cc92f48867376187c4cccbaf1ae1ec0a28463427a6ee58d93c4456c27ab","unstructured":"no","targets":["method_result:list_bridges#/methods/list_bridges/returns/properties/success"]},
"group#7b28e103bfdbc966bc5abf804754341e0edadfd639264bb91c128dde5606a7de":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7b28e103bfdbc966bc5abf804754341e0edadfd639264bb91c128dde5606a7de","unstructured":"yes","targets":["method_input:list_dbs#/methods/list_dbs/args"]},
"group#81d48739de20d18719781d7def4dd7b670c2f07c30e4071f5f669d3dcebd6abd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"81d48739de20d18719781d7def4dd7b670c2f07c30e4071f5f669d3dcebd6abd","unstructured":"yes","targets":["method_result:list_dbs#/methods/list_dbs/returns"]},
"group#cc821e2317dc0522b5a5547b5b1ac002769da1d292c73c16a79d0471a816a0fd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"cc821e2317dc0522b5a5547b5b1ac002769da1d292c73c16a79d0471a816a0fd","unstructured":"no","targets":["method_result:list_dbs#/methods/list_dbs/returns/properties/success"]},
"group#51dcc28a820e41639c73db01fb7e2932aa4f95b7074fa8c6f3f6619d122b8f93":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"51dcc28a820e41639c73db01fb7e2932aa4f95b7074fa8c6f3f6619d122b8f93","unstructured":"yes","targets":["method_input:list_ports#/methods/list_ports/args"]},
"group#1883552b5cf60f485d382355c02400101a0b1df0bb4b0d62bd2ecbc116b15acf":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1883552b5cf60f485d382355c02400101a0b1df0bb4b0d62bd2ecbc116b15acf","unstructured":"yes","targets":["method_result:list_ports#/methods/list_ports/returns"]},
"group#fdb64aca344221292194a0de3def243479affee52311563a4d8348d22bee2c4e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"fdb64aca344221292194a0de3def243479affee52311563a4d8348d22bee2c4e","unstructured":"no","targets":["method_result:list_ports#/methods/list_ports/returns/properties/success"]},
"group#406d9472ff9e1f1a5926c1249d47db18b21129415b5b31b140be6a21c3a23192":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"406d9472ff9e1f1a5926c1249d47db18b21129415b5b31b140be6a21c3a23192","unstructured":"yes","targets":["method_input:remove_port#/methods/remove_port/args"]},
"group#c71203ffe4c08fcfbb68fba91d28ae62117234a6e58d6ccab0df0b0579519147":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c71203ffe4c08fcfbb68fba91d28ae62117234a6e58d6ccab0df0b0579519147","unstructured":"yes","targets":["method_result:remove_port#/methods/remove_port/returns"]},
"group#e3f62c65dd9ec87b9388ba5e72b13018ec5d9e69952d1b6a002ac466cee1bed3":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"e3f62c65dd9ec87b9388ba5e72b13018ec5d9e69952d1b6a002ac466cee1bed3","unstructured":"no","targets":["method_result:remove_port#/methods/remove_port/returns/properties/success"]}
}"####,
    }
}
// End source-owned Jev field context.
