//! Schema carrier for durable shared Unix-socket registrations.
//!
//! The bridge owns and binds the listener. Runtime methods store metadata only.

use anyhow::{Result, bail};
use async_trait::async_trait;
use op_state::{ApplyResult, Checkpoint, DiffMetadata, PluginCapabilities, StateDiff, StatePlugin};
use serde::{Deserialize, Serialize};
use simd_json::OwnedValue as Value;

fn default_protocol() -> String {
    "grpc".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(extend("x-oscal-subid" = "sch.software.shared-unix-socket.registration.schema@v2"))]
pub struct SharedRegistration {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_977a3746f2ab4b789b86d8eb_structured-v3_3","chunk_sha256":"4fb32ed32c0a1f46007c8536d3f64cebeec497746be5c7cb1d3f1220ba54641c","source_sha256":"03b5f397d4b970a7ee33c7c1181f0d9384d24de9ee3cff091ce3aae7215f4364","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/ia/ia-4.md","version_id":"ver_977a3746f2ab4b789b86d8eb"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"6f9274430bc6b0880dc4d85a22c8b956c1508d5490b13395ffdc4b48b3b97c58","unstructured":"yes"} */ /// Stable across updates to the same registration name.
    #[schemars(extend("x-oscal-subid" = "obs.service.shared-unix-socket.registration.id@v1"))]
    pub id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2d9e3f718b19d035fe64a18ceef1e7f64dd8291f16583266f60790c71d39b9dd","unstructured":"yes"} */ #[schemars(extend("x-oscal-subid" = "mut.service.shared-unix-socket.registration.name@v1"))]
    pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"14d2d1f776ee8ac04772e6a7dc58ce62e9d3d1a245cfb4b299fbcfc4681caf94","unstructured":"yes"} */ /// Recorded metadata only; this plugin opens no ports.
    #[schemars(extend("x-oscal-subid" = "mut.service.shared-unix-socket.registration.ports@v1"))]
    pub ports: Vec<u16>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"9ceabddcbccfbee459ab0b72a63a648c3ef2be9722f915eb9adb9024be6e6ad7","unstructured":"yes"} */ #[serde(default = "default_protocol")]
    #[schemars(extend("x-oscal-subid" = "obs.service.shared-unix-socket.registration.protocol@v1"))]
    pub protocol: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"c3ab907447d0d6df4831921b940a6bdbc3ead0a217b653f55fc4a1a2476f1eb3","unstructured":"yes"} */ pub created_at: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"c04a339bac14243d677865d627746cfdf5051908258f1d76f911faa3ddc392e3","unstructured":"yes"} */ pub updated_at: String,
}

/// Public metadata shape. Values come from the durable method adapter, never a
/// sealed-schema example.
#[derive(Debug, Clone, Serialize, Deserialize, Default, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.software.plugin.shared-unix-socket.schema@v2"))]
#[schemars(extend("x-oscal-category" = "service"))]
pub struct SharedUnixSocketState {
    #[schemars(extend("x-oscal-subid" = "obs.service.shared-unix-socket.registrations@v1"))]
    pub registrations: Vec<SharedRegistration>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateUnixSocketInput {
    pub name: String,
    pub ports: Vec<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct CreateUnixSocketOutput {
    pub registration: SharedRegistration,
    pub created: bool,
    pub changed: bool,
    pub revision: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ListRegistrationsOutput {
    pub registrations: Vec<SharedRegistration>,
    pub revision: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SharedUnixSocketConfig {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"5d9eaf331fadd99cd0460b9c939dfce605c92084cfa5576de5b2509f830bd053","unstructured":"yes"} */ /// Exact listener path supplied by bridge startup.
    pub shared_socket: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8e95cd26a1439bc27150dbfe19d9fe02168578ec18f9aca66e54296a50835353","unstructured":"yes"} */ pub listener_owner: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bf16d40f2ad41f0dd2ff278a52eb78d8c21d4d2e403c7c3889046162bf3e0602","unstructured":"no"} */ pub registration_count: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9b229415e75dffd45c6d3606bc6bbb7103e7025b24a4d11c60137654b7c2f14d","unstructured":"no"} */ pub revision: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct GetConfigOutput {
    pub config: SharedUnixSocketConfig,
}

pub struct SharedUnixSocketPlugin;

impl SharedUnixSocketPlugin {
    pub fn new() -> Self {
        Self
    }
}

impl Default for SharedUnixSocketPlugin {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl StatePlugin for SharedUnixSocketPlugin {
    fn name(&self) -> &str {
        "shared_unix_socket"
    }

    fn version(&self) -> &str {
        "2.0.0"
    }

    fn schema(&self) -> Option<op_state_store::PluginSchema> {
        let mut schema = super::plugin_scaffold_helpers::shared_unix_socket_plugin_schema();
        super::common::oscal::ensure_category_metadata_fields(&mut schema);
        Some(schema.subsidiary(|capability| matches!(capability, "shared_unix_socket.read")))
    }

    async fn calculate_diff(&self, _current: &Value, _desired: &Value) -> Result<StateDiff> {
        Ok(StateDiff {
            plugin: self.name().to_string(),
            actions: vec![],
            metadata: DiffMetadata {
                timestamp: chrono::Utc::now().timestamp(),
                current_hash: String::new(),
                desired_hash: String::new(),
            },
        })
    }

    async fn apply_state(&self, _diff: &StateDiff) -> Result<ApplyResult> {
        Ok(ApplyResult {
            success: true,
            changes_applied: vec![],
            errors: vec![],
            checkpoint: None,
        })
    }

    async fn verify_state(&self, _desired: &Value) -> Result<bool> {
        bail!("shared Unix-socket metadata has no StatePlugin verification operation")
    }

    async fn create_checkpoint(&self) -> Result<Checkpoint> {
        bail!("shared Unix-socket metadata has no StatePlugin checkpoint operation")
    }

    async fn rollback(&self, _checkpoint: &Checkpoint) -> Result<()> {
        bail!("shared Unix-socket metadata has no StatePlugin rollback operation")
    }

    fn capabilities(&self) -> PluginCapabilities {
        PluginCapabilities {
            supports_rollback: false,
            supports_checkpoints: false,
            supports_verification: false,
            atomic_operations: false,
        }
    }
}

pub(crate) fn shared_unix_socket_schema() -> op_state_store::PluginSchema {
    let root = serde_json::to_value(schemars::schema_for!(SharedUnixSocketState))
        .expect("schemars schema serializes to JSON");
    let mut schema = super::schemars_adapter::plugin_schema_from_json(
        "shared_unix_socket",
        "2.0.0",
        "Durable service registrations for the bridge-owned shared Unix socket",
        &root,
    );
    use super::plugin_scaffold_helpers::method_decl_from_schemars_with_output;
    use op_state_store::SideEffect;

    schema.methods.insert(
        "create_unix_socket".to_string(),
        method_decl_from_schemars_with_output::<CreateUnixSocketInput, CreateUnixSocketOutput>(
            "create_unix_socket",
            SideEffect::Mutation,
            true,
            "shared_unix_socket.invoke",
            "mut.service.shared-unix-socket.create@v2",
        ),
    );
    schema.methods.insert(
        "list_registrations".to_string(),
        method_decl_from_schemars_with_output::<(), ListRegistrationsOutput>(
            "list_registrations",
            SideEffect::Read,
            true,
            "shared_unix_socket.read",
            "obs.service.shared-unix-socket.registrations.list@v2",
        ),
    );
    schema.methods.insert(
        "get_config".to_string(),
        method_decl_from_schemars_with_output::<(), GetConfigOutput>(
            "get_config",
            SideEffect::Read,
            true,
            "shared_unix_socket.read",
            "obs.service.shared-unix-socket.config.get@v2",
        ),
    );
    schema.capabilities.insert(
        "shared_unix_socket.invoke".to_string(),
        op_state_store::CapabilityDecl {
            id: "shared_unix_socket.invoke".to_string(),
            description: "Grants only durable create_unix_socket metadata registration; it does not grant listener or routing control.".to_string(),
        },
    );
    schema.capabilities.insert(
        "shared_unix_socket.read".to_string(),
        op_state_store::CapabilityDecl {
            id: "shared_unix_socket.read".to_string(),
            description: "Grants: list_registrations, get_config.".to_string(),
        },
    );
    schema
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retained_methods_have_typed_outputs_and_matching_names() {
        let schema = shared_unix_socket_schema();
        assert_eq!(schema.version, "2.0.0");
        for name in ["create_unix_socket", "list_registrations", "get_config"] {
            let method = &schema.methods[name];
            assert_eq!(method.name, name);
            assert!(method.returns.is_some());
        }
    }
}

inventory::submit! {
    crate::default_registry::PluginReg::new("shared_unix_socket", |_ctx| std::sync::Arc::new(SharedUnixSocketPlugin::new()))
}

// Source-owned Jev field context. Candidate classifications require review.
inventory::submit! {
    op_blob::field_context::PluginFieldContexts {
        plugin_id: "shared_unix_socket",
        contract_sha256: "89707a31a0d8abf3e594c64d8858b5c0a6762d71e461f8d949ebdd74a998c1cb",
        annotations_json: r####"{
"group#6f9274430bc6b0880dc4d85a22c8b956c1508d5490b13395ffdc4b48b3b97c58":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_977a3746f2ab4b789b86d8eb_structured-v3_3","chunk_sha256":"4fb32ed32c0a1f46007c8536d3f64cebeec497746be5c7cb1d3f1220ba54641c","source_sha256":"03b5f397d4b970a7ee33c7c1181f0d9384d24de9ee3cff091ce3aae7215f4364","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/ia/ia-4.md","version_id":"ver_977a3746f2ab4b789b86d8eb"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"6f9274430bc6b0880dc4d85a22c8b956c1508d5490b13395ffdc4b48b3b97c58","unstructured":"yes","targets":["method_result:create_unix_socket#/methods/create_unix_socket/returns/$defs/SharedRegistration/properties/id","method_result:list_registrations#/methods/list_registrations/returns/$defs/SharedRegistration/properties/id","state#/fields/registrations/field_type/array/object/id"]},
"group#2d9e3f718b19d035fe64a18ceef1e7f64dd8291f16583266f60790c71d39b9dd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2d9e3f718b19d035fe64a18ceef1e7f64dd8291f16583266f60790c71d39b9dd","unstructured":"yes","targets":["method_result:create_unix_socket#/methods/create_unix_socket/returns/$defs/SharedRegistration/properties/name","method_result:list_registrations#/methods/list_registrations/returns/$defs/SharedRegistration/properties/name"]},
"group#14d2d1f776ee8ac04772e6a7dc58ce62e9d3d1a245cfb4b299fbcfc4681caf94":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"14d2d1f776ee8ac04772e6a7dc58ce62e9d3d1a245cfb4b299fbcfc4681caf94","unstructured":"yes","targets":["method_result:create_unix_socket#/methods/create_unix_socket/returns/$defs/SharedRegistration/properties/ports","method_result:list_registrations#/methods/list_registrations/returns/$defs/SharedRegistration/properties/ports","state#/fields/registrations/field_type/array/object/ports"]},
"group#9ceabddcbccfbee459ab0b72a63a648c3ef2be9722f915eb9adb9024be6e6ad7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"9ceabddcbccfbee459ab0b72a63a648c3ef2be9722f915eb9adb9024be6e6ad7","unstructured":"yes","targets":["method_result:create_unix_socket#/methods/create_unix_socket/returns/$defs/SharedRegistration/properties/protocol","method_result:list_registrations#/methods/list_registrations/returns/$defs/SharedRegistration/properties/protocol"]},
"group#c3ab907447d0d6df4831921b940a6bdbc3ead0a217b653f55fc4a1a2476f1eb3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"c3ab907447d0d6df4831921b940a6bdbc3ead0a217b653f55fc4a1a2476f1eb3","unstructured":"yes","targets":["method_result:create_unix_socket#/methods/create_unix_socket/returns/$defs/SharedRegistration/properties/created_at","method_result:list_registrations#/methods/list_registrations/returns/$defs/SharedRegistration/properties/created_at"]},
"group#c04a339bac14243d677865d627746cfdf5051908258f1d76f911faa3ddc392e3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"c04a339bac14243d677865d627746cfdf5051908258f1d76f911faa3ddc392e3","unstructured":"yes","targets":["method_result:create_unix_socket#/methods/create_unix_socket/returns/$defs/SharedRegistration/properties/updated_at","method_result:list_registrations#/methods/list_registrations/returns/$defs/SharedRegistration/properties/updated_at"]},
"group#5d9eaf331fadd99cd0460b9c939dfce605c92084cfa5576de5b2509f830bd053":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"5d9eaf331fadd99cd0460b9c939dfce605c92084cfa5576de5b2509f830bd053","unstructured":"yes","targets":["method_result:get_config#/methods/get_config/returns/$defs/SharedUnixSocketConfig/properties/shared_socket"]},
"group#8e95cd26a1439bc27150dbfe19d9fe02168578ec18f9aca66e54296a50835353":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8e95cd26a1439bc27150dbfe19d9fe02168578ec18f9aca66e54296a50835353","unstructured":"yes","targets":["method_result:get_config#/methods/get_config/returns/$defs/SharedUnixSocketConfig/properties/listener_owner"]},
"group#bf16d40f2ad41f0dd2ff278a52eb78d8c21d4d2e403c7c3889046162bf3e0602":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bf16d40f2ad41f0dd2ff278a52eb78d8c21d4d2e403c7c3889046162bf3e0602","unstructured":"no","targets":["method_result:get_config#/methods/get_config/returns/$defs/SharedUnixSocketConfig/properties/registration_count"]},
"group#9b229415e75dffd45c6d3606bc6bbb7103e7025b24a4d11c60137654b7c2f14d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9b229415e75dffd45c6d3606bc6bbb7103e7025b24a4d11c60137654b7c2f14d","unstructured":"no","targets":["method_result:get_config#/methods/get_config/returns/$defs/SharedUnixSocketConfig/properties/revision"]},
"group#cb6c04dc74475315c57e355bc1f0ba67fcf247d8b387445f50c7377101d616b3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"cb6c04dc74475315c57e355bc1f0ba67fcf247d8b387445f50c7377101d616b3","unstructured":"yes","targets":["state#/fields/registrations"]},
"group#22543f1a208743267bcdf4c2ea67a3aceb79622754c02aab8ee9da66c58d793c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"22543f1a208743267bcdf4c2ea67a3aceb79622754c02aab8ee9da66c58d793c","unstructured":"yes","targets":["state#/fields/registrations/field_type/array"]},
"group#5691af110e23fc59f3afdeaa41f122c4d5db85ab0d84aa0d7369c2f4bf0cb9a9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"5691af110e23fc59f3afdeaa41f122c4d5db85ab0d84aa0d7369c2f4bf0cb9a9","unstructured":"yes","targets":["state#/fields/registrations/field_type/array/object/created_at"]},
"group#4447fdefda3b939ae61f775dda76e973d572d9463370f79307a40d75ced91178":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4447fdefda3b939ae61f775dda76e973d572d9463370f79307a40d75ced91178","unstructured":"yes","targets":["state#/fields/registrations/field_type/array/object/name"]},
"group#310bd64f7f13cf80ed948111d66aac114396c0dbd86d42141046d96c4f5cee33":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_c975e34eb8757ad80f40a5a0_structured-v3_9","chunk_sha256":"b50b3ecee3e2665f3cfa32bfbd3edcbd97e1bee53501d54da425d584681dca5f","source_sha256":"c02062bbc6f5092012286cbc6161b643eb6aecfbb918cb5790be777860da2c11","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_poam_schema.json","version_id":"ver_c975e34eb8757ad80f40a5a0"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"310bd64f7f13cf80ed948111d66aac114396c0dbd86d42141046d96c4f5cee33","unstructured":"unresolved","targets":["state#/fields/registrations/field_type/array/object/ports/field_type/array"]},
"group#dabd5672d0f76d350c9029a37ee92b5ee33a49bc93b3368cc58aca67aa0de7de":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"dabd5672d0f76d350c9029a37ee92b5ee33a49bc93b3368cc58aca67aa0de7de","unstructured":"yes","targets":["state#/fields/registrations/field_type/array/object/protocol"]},
"group#81ab8281893e457c07b8496c58a8bc359fd77bf6ec849c128f1b26e7fce5cb29":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"81ab8281893e457c07b8496c58a8bc359fd77bf6ec849c128f1b26e7fce5cb29","unstructured":"yes","targets":["state#/fields/registrations/field_type/array/object/updated_at"]},
"group#ffcf875188512449c853da9e57a4a38e1c4ba827295df869967a830dfec71d3e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ffcf875188512449c853da9e57a4a38e1c4ba827295df869967a830dfec71d3e","unstructured":"no","targets":["method_input:create_unix_socket#/methods/create_unix_socket/args"]},
"group#1718eeaae56a8b02199d41c9d02ddf19c286ef0ec99f84cc7097cf6dcdce818f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1718eeaae56a8b02199d41c9d02ddf19c286ef0ec99f84cc7097cf6dcdce818f","unstructured":"no","targets":["method_input:create_unix_socket#/methods/create_unix_socket/args/additionalProperties"]},
"group#e19137a4d3b6741707280df055d25ba5d4c35d48b973b2e5b6a0cc64ead692a8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e19137a4d3b6741707280df055d25ba5d4c35d48b973b2e5b6a0cc64ead692a8","unstructured":"yes","targets":["method_input:create_unix_socket#/methods/create_unix_socket/args/properties/name"]},
"group#9ecefa95e58a04b3445088537067df4466d5a551b2dc3507e57b46a4e30d090f":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_da610c8e1689cfaee8c9e933_structured-v3_1420","chunk_sha256":"d4c3e731f051c4659f4680aeb7bf648386cfb4bd6a31afebfcecbfccca5aab9f","source_sha256":"694a5a3ea7bf1f78af112f5634af33fca9c22f6044c2bc824565876e5126e893","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-172/rev3/json/NIST_SP800-172_rev3_catalog.json","version_id":"ver_da610c8e1689cfaee8c9e933"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"9ecefa95e58a04b3445088537067df4466d5a551b2dc3507e57b46a4e30d090f","unstructured":"unresolved","targets":["method_input:create_unix_socket#/methods/create_unix_socket/args/properties/ports"]},
"group#5226a3c7a424656dcf880b420760773549cfabc14828b9d3ea49c30c83bec6d3":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5226a3c7a424656dcf880b420760773549cfabc14828b9d3ea49c30c83bec6d3","unstructured":"no","targets":["method_input:create_unix_socket#/methods/create_unix_socket/args/properties/ports/items"]},
"group#05ca6ee4442185c91e05242d342de97d7707482f65356623939f92bcb00cbc53":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"05ca6ee4442185c91e05242d342de97d7707482f65356623939f92bcb00cbc53","unstructured":"unresolved","targets":["method_result:create_unix_socket#/methods/create_unix_socket/returns"]},
"group#a90984e86f254c8953aefa9b2e148e9e6074c076bf04d5f8fe46ff6bdfb7f3ae":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a90984e86f254c8953aefa9b2e148e9e6074c076bf04d5f8fe46ff6bdfb7f3ae","unstructured":"unresolved","targets":["method_result:create_unix_socket#/methods/create_unix_socket/returns/$defs/SharedRegistration","method_result:list_registrations#/methods/list_registrations/returns/$defs/SharedRegistration"]},
"group#329f23dada8080580d68f9266250bb801f702041060f1695ea31a0e917fb6ee0":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"329f23dada8080580d68f9266250bb801f702041060f1695ea31a0e917fb6ee0","unstructured":"no","targets":["method_result:create_unix_socket#/methods/create_unix_socket/returns/$defs/SharedRegistration/additionalProperties","method_result:list_registrations#/methods/list_registrations/returns/$defs/SharedRegistration/additionalProperties"]},
"group#423f645fcb76a3dd8e98cf446acfe6ff03c29efd4ffd88a208acefa12cdc7182":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_872ff7a74733823b2000088d_structured-v3_16","chunk_sha256":"d03414c9bfe5ced889001e8a6c8c9672a8b99cd5e5106f2cea828d1f68ccd8bb","source_sha256":"3027ffb23ba94a8ca4e43ce9417cf2b02f27b7c36d8a4ead8fe2905483c6d10a","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_ssp_schema.json","version_id":"ver_872ff7a74733823b2000088d"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"423f645fcb76a3dd8e98cf446acfe6ff03c29efd4ffd88a208acefa12cdc7182","unstructured":"no","targets":["method_result:create_unix_socket#/methods/create_unix_socket/returns/$defs/SharedRegistration/properties/ports/items","method_result:list_registrations#/methods/list_registrations/returns/$defs/SharedRegistration/properties/ports/items"]},
"group#dff6d8c5d67138f5a852dde4721c4eeaf71b235f60925fe19adeb0aed3ef1e7b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"dff6d8c5d67138f5a852dde4721c4eeaf71b235f60925fe19adeb0aed3ef1e7b","unstructured":"no","targets":["method_result:create_unix_socket#/methods/create_unix_socket/returns/properties/changed"]},
"group#71746583267af8bae4e01ff9ed7c207dc663060987fe864991bda51bb3d2f181":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"71746583267af8bae4e01ff9ed7c207dc663060987fe864991bda51bb3d2f181","unstructured":"no","targets":["method_result:create_unix_socket#/methods/create_unix_socket/returns/properties/created"]},
"group#0af8d2e3c43829f3a2b5104daf55608af5fc627efe3a4b640499af4ba2b919f3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"0af8d2e3c43829f3a2b5104daf55608af5fc627efe3a4b640499af4ba2b919f3","unstructured":"unresolved","targets":["method_result:create_unix_socket#/methods/create_unix_socket/returns/properties/registration"]},
"group#f4c11d80221a0cb36d562d8fa6f10a5fbe57b532dcef788ec565c67a34b0fc86":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f4c11d80221a0cb36d562d8fa6f10a5fbe57b532dcef788ec565c67a34b0fc86","unstructured":"no","targets":["method_result:create_unix_socket#/methods/create_unix_socket/returns/properties/revision"]},
"group#ab16a78f48179db98488dd1527e826f0e32ca1904a3abf05727c503aebc32596":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ab16a78f48179db98488dd1527e826f0e32ca1904a3abf05727c503aebc32596","unstructured":"no","targets":["method_input:get_config#/methods/get_config/args"]},
"group#d54a8621bd03a0902a885623bf4bb4d22313140584b72999e145c8e160688972":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d54a8621bd03a0902a885623bf4bb4d22313140584b72999e145c8e160688972","unstructured":"yes","targets":["method_result:get_config#/methods/get_config/returns"]},
"group#bdbc0a2cebac4d4ae335741ce51165cfa62e9e8d9fbd01d4e8b36078d5adb7bb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"bdbc0a2cebac4d4ae335741ce51165cfa62e9e8d9fbd01d4e8b36078d5adb7bb","unstructured":"unresolved","targets":["method_result:get_config#/methods/get_config/returns/$defs/SharedUnixSocketConfig"]},
"group#bb5c79227afa1d5ea5896f73ec3b6ea2534f02d7e1f6463c194333b08ddb089f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"bb5c79227afa1d5ea5896f73ec3b6ea2534f02d7e1f6463c194333b08ddb089f","unstructured":"unresolved","targets":["method_result:get_config#/methods/get_config/returns/properties/config"]},
"group#71af25d85bfcc9e54374d2e1508182a49fd72be95fb7a9f62e1746931b8c1221":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"71af25d85bfcc9e54374d2e1508182a49fd72be95fb7a9f62e1746931b8c1221","unstructured":"no","targets":["method_input:list_registrations#/methods/list_registrations/args"]},
"group#747e72801987d64cc965048ce15da5a15c04846178a8f9e498a1232eb172d182":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"747e72801987d64cc965048ce15da5a15c04846178a8f9e498a1232eb172d182","unstructured":"yes","targets":["method_result:list_registrations#/methods/list_registrations/returns"]},
"group#9e77253abf23c11653b9e11619cc409435a872feda9a0162d2124c5db4edc711":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9e77253abf23c11653b9e11619cc409435a872feda9a0162d2124c5db4edc711","unstructured":"yes","targets":["method_result:list_registrations#/methods/list_registrations/returns/properties/registrations"]},
"group#2a8a2380ec4f71a0c926092d9938650b30227a82177093ce016cc60b456a1bae":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2a8a2380ec4f71a0c926092d9938650b30227a82177093ce016cc60b456a1bae","unstructured":"unresolved","targets":["method_result:list_registrations#/methods/list_registrations/returns/properties/registrations/items"]},
"group#4cdeb22f24efaa9addf9fa6b8a7697d9c4ca994e89765f56e04472350cb91fe7":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4cdeb22f24efaa9addf9fa6b8a7697d9c4ca994e89765f56e04472350cb91fe7","unstructured":"no","targets":["method_result:list_registrations#/methods/list_registrations/returns/properties/revision"]}
}"####,
    }
}
// End source-owned Jev field context.
