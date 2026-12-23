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
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_977a3746f2ab4b789b86d8eb_structured-v3_3","chunk_sha256":"4fb32ed32c0a1f46007c8536d3f64cebeec497746be5c7cb1d3f1220ba54641c","source_sha256":"03b5f397d4b970a7ee33c7c1181f0d9384d24de9ee3cff091ce3aae7215f4364","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/ia/ia-4.md","version_id":"ver_977a3746f2ab4b789b86d8eb"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":360,"context":"structural_metadata","pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"1665a060d211b59a2e44d3b5d64d71ccfcba0e465e965fbafc7ff0dcd2b44de3","unstructured":"yes"} */ /// Stable across updates to the same registration name.
    #[schemars(extend("x-oscal-subid" = "obs.service.shared-unix-socket.registration.id@v1"))]
    pub id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"application_component","ip":[40,970],"pii":[250,750]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5253d4eb0344ca37bf7811b18def2575e233198cbb219abfccc81798311d48f4","unstructured":"yes"} */ #[schemars(extend("x-oscal-subid" = "mut.service.shared-unix-socket.registration.name@v1"))]
    pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1218b6daab74f39957c7950bfc6f96887f2c3f24b30d82ee8e7b4ebd29e00119","unstructured":"yes"} */ /// Recorded metadata only; this plugin opens no ports.
    #[schemars(extend("x-oscal-subid" = "mut.service.shared-unix-socket.registration.ports@v1"))]
    pub ports: Vec<u16>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"2f7dc46cefad28f9be6b8bd5ff3ff31afde6c0aeafa26757e1db5e6644fd2686","unstructured":"yes"} */ #[serde(default = "default_protocol")]
    #[schemars(extend("x-oscal-subid" = "obs.service.shared-unix-socket.registration.protocol@v1"))]
    pub protocol: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"structural_metadata","ip":[0,1000],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"24196ba486c15fde6d54c104131aaca4944775ffbfb660bc402331f380f7a140","unstructured":"yes"} */ pub created_at: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"structural_metadata","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"5929fe6b0c8430accac3978437d56c12f3acf7a29d95208fdcf8ebb1eb33756a","unstructured":"yes"} */ pub updated_at: String,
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"infrastructure","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"9447a982c40d71f021829b2df95cdd09a2441395d210d771ebff34d6a4b69be9","unstructured":"yes"} */ /// Exact listener path supplied by bridge startup.
    pub shared_socket: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"application_component","ip":[20,980],"pii":[380,630]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2012287fbdd7ca65fe3d299eda130f09cc58b26dcdbf6f6d502c0206c84ae345","unstructured":"yes"} */ pub listener_owner: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"application_component","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b485c00f05fd1dec2a6c0b136cfc2bc306c2494e759b617182aacde194182b76","unstructured":"no"} */ pub registration_count: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"application_component","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b0321ed85bf3d04d6b5084e307b6ab857337144504ed5cc344cd6f5cbd5e38ec","unstructured":"no"} */ pub revision: u64,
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
"group#1665a060d211b59a2e44d3b5d64d71ccfcba0e465e965fbafc7ff0dcd2b44de3":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_977a3746f2ab4b789b86d8eb_structured-v3_3","chunk_sha256":"4fb32ed32c0a1f46007c8536d3f64cebeec497746be5c7cb1d3f1220ba54641c","source_sha256":"03b5f397d4b970a7ee33c7c1181f0d9384d24de9ee3cff091ce3aae7215f4364","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/ia/ia-4.md","version_id":"ver_977a3746f2ab4b789b86d8eb"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":360,"context":"structural_metadata","pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"1665a060d211b59a2e44d3b5d64d71ccfcba0e465e965fbafc7ff0dcd2b44de3","unstructured":"yes","targets":["method_result:create_unix_socket#/methods/create_unix_socket/returns/$defs/SharedRegistration/properties/id","method_result:list_registrations#/methods/list_registrations/returns/$defs/SharedRegistration/properties/id","state#/fields/registrations/field_type/array/object/id"]},
"group#5253d4eb0344ca37bf7811b18def2575e233198cbb219abfccc81798311d48f4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"application_component","ip":[40,970],"pii":[250,750]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5253d4eb0344ca37bf7811b18def2575e233198cbb219abfccc81798311d48f4","unstructured":"yes","targets":["method_result:create_unix_socket#/methods/create_unix_socket/returns/$defs/SharedRegistration/properties/name","method_result:list_registrations#/methods/list_registrations/returns/$defs/SharedRegistration/properties/name"]},
"group#1218b6daab74f39957c7950bfc6f96887f2c3f24b30d82ee8e7b4ebd29e00119":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1218b6daab74f39957c7950bfc6f96887f2c3f24b30d82ee8e7b4ebd29e00119","unstructured":"yes","targets":["method_result:create_unix_socket#/methods/create_unix_socket/returns/$defs/SharedRegistration/properties/ports","method_result:list_registrations#/methods/list_registrations/returns/$defs/SharedRegistration/properties/ports","state#/fields/registrations/field_type/array/object/ports"]},
"group#2f7dc46cefad28f9be6b8bd5ff3ff31afde6c0aeafa26757e1db5e6644fd2686":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"2f7dc46cefad28f9be6b8bd5ff3ff31afde6c0aeafa26757e1db5e6644fd2686","unstructured":"yes","targets":["method_result:create_unix_socket#/methods/create_unix_socket/returns/$defs/SharedRegistration/properties/protocol","method_result:list_registrations#/methods/list_registrations/returns/$defs/SharedRegistration/properties/protocol"]},
"group#24196ba486c15fde6d54c104131aaca4944775ffbfb660bc402331f380f7a140":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"structural_metadata","ip":[0,1000],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"24196ba486c15fde6d54c104131aaca4944775ffbfb660bc402331f380f7a140","unstructured":"yes","targets":["method_result:create_unix_socket#/methods/create_unix_socket/returns/$defs/SharedRegistration/properties/created_at","method_result:list_registrations#/methods/list_registrations/returns/$defs/SharedRegistration/properties/created_at"]},
"group#5929fe6b0c8430accac3978437d56c12f3acf7a29d95208fdcf8ebb1eb33756a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"structural_metadata","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"5929fe6b0c8430accac3978437d56c12f3acf7a29d95208fdcf8ebb1eb33756a","unstructured":"yes","targets":["method_result:create_unix_socket#/methods/create_unix_socket/returns/$defs/SharedRegistration/properties/updated_at","method_result:list_registrations#/methods/list_registrations/returns/$defs/SharedRegistration/properties/updated_at"]},
"group#9447a982c40d71f021829b2df95cdd09a2441395d210d771ebff34d6a4b69be9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"infrastructure","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"9447a982c40d71f021829b2df95cdd09a2441395d210d771ebff34d6a4b69be9","unstructured":"yes","targets":["method_result:get_config#/methods/get_config/returns/$defs/SharedUnixSocketConfig/properties/shared_socket"]},
"group#2012287fbdd7ca65fe3d299eda130f09cc58b26dcdbf6f6d502c0206c84ae345":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"application_component","ip":[20,980],"pii":[380,630]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2012287fbdd7ca65fe3d299eda130f09cc58b26dcdbf6f6d502c0206c84ae345","unstructured":"yes","targets":["method_result:get_config#/methods/get_config/returns/$defs/SharedUnixSocketConfig/properties/listener_owner"]},
"group#b485c00f05fd1dec2a6c0b136cfc2bc306c2494e759b617182aacde194182b76":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"application_component","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b485c00f05fd1dec2a6c0b136cfc2bc306c2494e759b617182aacde194182b76","unstructured":"no","targets":["method_result:get_config#/methods/get_config/returns/$defs/SharedUnixSocketConfig/properties/registration_count"]},
"group#b0321ed85bf3d04d6b5084e307b6ab857337144504ed5cc344cd6f5cbd5e38ec":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"application_component","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b0321ed85bf3d04d6b5084e307b6ab857337144504ed5cc344cd6f5cbd5e38ec","unstructured":"no","targets":["method_result:get_config#/methods/get_config/returns/$defs/SharedUnixSocketConfig/properties/revision"]},
"group#533096036479fcbe46f366f7976f96352ba0b3a9de147cc2abafbdec3e289a56":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[20,980],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"533096036479fcbe46f366f7976f96352ba0b3a9de147cc2abafbdec3e289a56","unstructured":"yes","targets":["state#/fields/registrations"]},
"group#28088747019b1d6626cb447f581aeb941f23ac2d849fc058e300b5ac9a49e8b9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"structural_metadata","ip":[20,990],"pii":[120,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"28088747019b1d6626cb447f581aeb941f23ac2d849fc058e300b5ac9a49e8b9","unstructured":"yes","targets":["state#/fields/registrations/field_type/array"]},
"group#e2a7c58b7623bfdbaaa21c660c3d9b3f1894e7574c8b3cda8074591c3e353d89":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"structural_metadata","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"e2a7c58b7623bfdbaaa21c660c3d9b3f1894e7574c8b3cda8074591c3e353d89","unstructured":"yes","targets":["state#/fields/registrations/field_type/array/object/created_at"]},
"group#181b6902fb0c2e35903299a11afd4680fc6ba429d7d2e8e8bc0ff943abeb1aa4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"application_component","ip":[60,950],"pii":[160,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"181b6902fb0c2e35903299a11afd4680fc6ba429d7d2e8e8bc0ff943abeb1aa4","unstructured":"yes","targets":["state#/fields/registrations/field_type/array/object/name"]},
"group#a129af870a9dd388f1bd09fc298dd1a685a0523c74ac7ec2b739795e6d03edd1":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_c975e34eb8757ad80f40a5a0_structured-v3_9","chunk_sha256":"b50b3ecee3e2665f3cfa32bfbd3edcbd97e1bee53501d54da425d584681dca5f","source_sha256":"c02062bbc6f5092012286cbc6161b643eb6aecfbb918cb5790be777860da2c11","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_poam_schema.json","version_id":"ver_c975e34eb8757ad80f40a5a0"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":620,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"a129af870a9dd388f1bd09fc298dd1a685a0523c74ac7ec2b739795e6d03edd1","unstructured":"unresolved","targets":["state#/fields/registrations/field_type/array/object/ports/field_type/array"]},
"group#950fa39cd2f965ac5ddf40d58139e5fb45661b7cd334d3a26fdc318d6b152651":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"950fa39cd2f965ac5ddf40d58139e5fb45661b7cd334d3a26fdc318d6b152651","unstructured":"yes","targets":["state#/fields/registrations/field_type/array/object/protocol"]},
"group#cd09f17c6c57ad54a85b9dded93a23343946d2a2b3e05c82eb35c63d51991c06":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"structural_metadata","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"cd09f17c6c57ad54a85b9dded93a23343946d2a2b3e05c82eb35c63d51991c06","unstructured":"yes","targets":["state#/fields/registrations/field_type/array/object/updated_at"]},
"group#e3f8f560ea420fc841172e832a2f4bccba8edcb9dadf7a62c89433956b4bd9ec":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"infrastructure","ip":[20,980],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e3f8f560ea420fc841172e832a2f4bccba8edcb9dadf7a62c89433956b4bd9ec","unstructured":"no","targets":["method_input:create_unix_socket#/methods/create_unix_socket/args"]},
"group#f4a5d33257a76d02ea36df4eefa324c0f6dc19335321bf73dfe4f7a5bb1326be":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"code_schema","ip":[30,980],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f4a5d33257a76d02ea36df4eefa324c0f6dc19335321bf73dfe4f7a5bb1326be","unstructured":"no","targets":["method_input:create_unix_socket#/methods/create_unix_socket/args/additionalProperties"]},
"group#b677f0e01438bc38bad3d4a35bea2767c15b761c090f415b3925518d52633f28":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"infrastructure","ip":[40,960],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b677f0e01438bc38bad3d4a35bea2767c15b761c090f415b3925518d52633f28","unstructured":"yes","targets":["method_input:create_unix_socket#/methods/create_unix_socket/args/properties/name"]},
"group#9c5699bc41a62baa44fee9f7c4171f3f509d9fb9a00bf7dcf5b2fb99229e0eef":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_da610c8e1689cfaee8c9e933_structured-v3_1420","chunk_sha256":"d4c3e731f051c4659f4680aeb7bf648386cfb4bd6a31afebfcecbfccca5aab9f","source_sha256":"694a5a3ea7bf1f78af112f5634af33fca9c22f6044c2bc824565876e5126e893","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-172/rev3/json/NIST_SP800-172_rev3_catalog.json","version_id":"ver_da610c8e1689cfaee8c9e933"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":660,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"9c5699bc41a62baa44fee9f7c4171f3f509d9fb9a00bf7dcf5b2fb99229e0eef","unstructured":"unresolved","targets":["method_input:create_unix_socket#/methods/create_unix_socket/args/properties/ports"]},
"group#02dcf96ca72fffcdcafea6ca097993cc624a9fdd270addb11c93b51593037d32":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"infrastructure","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"02dcf96ca72fffcdcafea6ca097993cc624a9fdd270addb11c93b51593037d32","unstructured":"no","targets":["method_input:create_unix_socket#/methods/create_unix_socket/args/properties/ports/items"]},
"group#18b1fd06bbbbdd4e2f9bae0cd45de307a7cba33c0b77f44a459b96acd2ebd7d4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"code_schema","ip":[20,980],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"18b1fd06bbbbdd4e2f9bae0cd45de307a7cba33c0b77f44a459b96acd2ebd7d4","unstructured":"unresolved","targets":["method_result:create_unix_socket#/methods/create_unix_socket/returns"]},
"group#b072f9286c01a60a124b1e561de209f6a8361b95cc56c7fedf842f3c992d4140":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"code_schema","ip":[30,980],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b072f9286c01a60a124b1e561de209f6a8361b95cc56c7fedf842f3c992d4140","unstructured":"unresolved","targets":["method_result:create_unix_socket#/methods/create_unix_socket/returns/$defs/SharedRegistration","method_result:list_registrations#/methods/list_registrations/returns/$defs/SharedRegistration"]},
"group#3f6b377e3f88a5dc601bb420919dae8c70c750703b0e12334fef3a6f70c7e6ae":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"code_schema","ip":[20,980],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3f6b377e3f88a5dc601bb420919dae8c70c750703b0e12334fef3a6f70c7e6ae","unstructured":"no","targets":["method_result:create_unix_socket#/methods/create_unix_socket/returns/$defs/SharedRegistration/additionalProperties","method_result:list_registrations#/methods/list_registrations/returns/$defs/SharedRegistration/additionalProperties"]},
"group#423f645fcb76a3dd8e98cf446acfe6ff03c29efd4ffd88a208acefa12cdc7182":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_872ff7a74733823b2000088d_structured-v3_16","chunk_sha256":"d03414c9bfe5ced889001e8a6c8c9672a8b99cd5e5106f2cea828d1f68ccd8bb","source_sha256":"3027ffb23ba94a8ca4e43ce9417cf2b02f27b7c36d8a4ead8fe2905483c6d10a","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_ssp_schema.json","version_id":"ver_872ff7a74733823b2000088d"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"423f645fcb76a3dd8e98cf446acfe6ff03c29efd4ffd88a208acefa12cdc7182","unstructured":"no","targets":["method_result:create_unix_socket#/methods/create_unix_socket/returns/$defs/SharedRegistration/properties/ports/items","method_result:list_registrations#/methods/list_registrations/returns/$defs/SharedRegistration/properties/ports/items"]},
"group#59114f72f8a7143e802aaad2d7b1680de4c8272c33cc85a7db6c17479feec1be":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"59114f72f8a7143e802aaad2d7b1680de4c8272c33cc85a7db6c17479feec1be","unstructured":"no","targets":["method_result:create_unix_socket#/methods/create_unix_socket/returns/properties/changed"]},
"group#54359714b68e79a68e18285a494b623cd28e2d49bff933b669a5f99bd9c4edec":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"54359714b68e79a68e18285a494b623cd28e2d49bff933b669a5f99bd9c4edec","unstructured":"no","targets":["method_result:create_unix_socket#/methods/create_unix_socket/returns/properties/created"]},
"group#6a5405e25843c57c4ad79bbc79201e0e6d56eedebfe949ad2c5574ea59d7b421":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[20,980],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"6a5405e25843c57c4ad79bbc79201e0e6d56eedebfe949ad2c5574ea59d7b421","unstructured":"unresolved","targets":["method_result:create_unix_socket#/methods/create_unix_socket/returns/properties/registration"]},
"group#1b0bd24a404fb2cf5a3fbef76d6c8e7ec1ea9022480dd39242dd2e0868e74353":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"structural_metadata","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1b0bd24a404fb2cf5a3fbef76d6c8e7ec1ea9022480dd39242dd2e0868e74353","unstructured":"no","targets":["method_result:create_unix_socket#/methods/create_unix_socket/returns/properties/revision"]},
"group#479169fdcd403fc47989df52448eaac6b26c3d3de49c07c73a5539fd19fe20fe":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"infrastructure","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"479169fdcd403fc47989df52448eaac6b26c3d3de49c07c73a5539fd19fe20fe","unstructured":"no","targets":["method_input:get_config#/methods/get_config/args"]},
"group#eb0df5b5b06f22ee2da78acb9b17517e830834097c35861e5a3a0ef2dc54e73a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"application_component","ip":[30,980],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"eb0df5b5b06f22ee2da78acb9b17517e830834097c35861e5a3a0ef2dc54e73a","unstructured":"yes","targets":["method_result:get_config#/methods/get_config/returns"]},
"group#0ecd769c7f89cd80bc670d7bdba764bfe3152d34a4e83e4b76aad5f6eceb8e23":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"application_component","ip":[40,970],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"0ecd769c7f89cd80bc670d7bdba764bfe3152d34a4e83e4b76aad5f6eceb8e23","unstructured":"unresolved","targets":["method_result:get_config#/methods/get_config/returns/$defs/SharedUnixSocketConfig"]},
"group#a1538bc26eaa1a78a8d92cee2de71366ddd0c83e01b1df241239eb843359937e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"application_component","ip":[40,970],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a1538bc26eaa1a78a8d92cee2de71366ddd0c83e01b1df241239eb843359937e","unstructured":"unresolved","targets":["method_result:get_config#/methods/get_config/returns/properties/config"]},
"group#c97e20d293fcb2e477f4a1482e75553c44972eb32cacce70ca350ba1e27ab9aa":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c97e20d293fcb2e477f4a1482e75553c44972eb32cacce70ca350ba1e27ab9aa","unstructured":"no","targets":["method_input:list_registrations#/methods/list_registrations/args"]},
"group#11178fc692485e833cfab7ac689e7bba8e8c1cd72f1bd0251a591078b6098e07":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"infrastructure","ip":[10,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"11178fc692485e833cfab7ac689e7bba8e8c1cd72f1bd0251a591078b6098e07","unstructured":"yes","targets":["method_result:list_registrations#/methods/list_registrations/returns"]},
"group#cc256c09291007ed3005d43a28aa3cecd38c2ab6246f1444afb6fb3e03bb95ec":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"infrastructure","ip":[20,990],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"cc256c09291007ed3005d43a28aa3cecd38c2ab6246f1444afb6fb3e03bb95ec","unstructured":"yes","targets":["method_result:list_registrations#/methods/list_registrations/returns/properties/registrations"]},
"group#025425631fa2a946ea2a0e9059b3a863ece235f3d8a11f9c20eb6e0545edebdb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"infrastructure","ip":[20,980],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"025425631fa2a946ea2a0e9059b3a863ece235f3d8a11f9c20eb6e0545edebdb","unstructured":"unresolved","targets":["method_result:list_registrations#/methods/list_registrations/returns/properties/registrations/items"]},
"group#2ef88327f216a6f209a5c12645b30eae5bd959104a99913ed2f66c9c35b03ba8":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"structural_metadata","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2ef88327f216a6f209a5c12645b30eae5bd959104a99913ed2f66c9c35b03ba8","unstructured":"no","targets":["method_result:list_registrations#/methods/list_registrations/returns/properties/revision"]}
}"####,
    }
}
// End source-owned Jev field context.
