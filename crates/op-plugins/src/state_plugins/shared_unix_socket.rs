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
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_977a3746f2ab4b789b86d8eb_structured-v3_3","chunk_sha256":"4fb32ed32c0a1f46007c8536d3f64cebeec497746be5c7cb1d3f1220ba54641c","source_sha256":"03b5f397d4b970a7ee33c7c1181f0d9384d24de9ee3cff091ce3aae7215f4364","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/ia/ia-4.md","version_id":"ver_977a3746f2ab4b789b86d8eb"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":360,"context":"structural_metadata","pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"9bf435f2d1d7d805d51d30a9b09959448903bfd70a9351439cf929c766d280a8","st":[57,900,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Stable across updates to the same registration name.
    #[schemars(extend("x-oscal-subid" = "obs.service.shared-unix-socket.registration.id@v1"))]
    pub id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"application_component","ip":[40,970],"pii":[250,750]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4dc3d87935b11c1645f1060c1a783dbd8eb6d45959a1810dfddbcc81d535a231","st":[57,520,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[schemars(extend("x-oscal-subid" = "mut.service.shared-unix-socket.registration.name@v1"))]
    pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fa07bdc62d8c94dbc510979f2811b4d7da4a1b818e07f8a13087fbcc2b162bad","st":[3,700,3],"unstructured":"yes","semantic_type_hint":"collection"} */ /// Recorded metadata only; this plugin opens no ports.
    #[schemars(extend("x-oscal-subid" = "mut.service.shared-unix-socket.registration.ports@v1"))]
    pub ports: Vec<u16>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"948d63ac460e738379abaa4bf06020b5dbe065e821ba9f4bd456398e8a21df60","st":[66,440,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default = "default_protocol")]
    #[schemars(extend("x-oscal-subid" = "obs.service.shared-unix-socket.registration.protocol@v1"))]
    pub protocol: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"structural_metadata","ip":[0,1000],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"837a677a03113e0558d4f7d628be083538e4645125e2f004d30f31e7b581e8c6","st":[68,960,1],"unstructured":"yes","semantic_type_hint":"timestamp"} */ pub created_at: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"structural_metadata","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"81a29e7519c9a996fb09efd76493c2ca7ec957ad9f4f496e36ef99bee9901c57","st":[68,960,1],"unstructured":"yes","semantic_type_hint":"timestamp"} */ pub updated_at: String,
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"infrastructure","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"6efbed9ccca8aaff6b8e562bd0e035b6f47b84832d6e88782e9a128c5277b945","st":[22,970,3],"unstructured":"yes","semantic_type_hint":"file_path"} */ /// Exact listener path supplied by bridge startup.
    pub shared_socket: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"application_component","ip":[20,980],"pii":[380,630]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1804c9f03ddf649ec92689e22e8e0c53d1a662d4f61b109d7743bb5629be6b6b","st":[24,350,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub listener_owner: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"application_component","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bc19992533c920fe5748d4a8fddac96221015ca6ff28f7ceb917ed4c038e88cc","st":[8,990,3],"unstructured":"no","semantic_type_hint":"count"} */ pub registration_count: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"application_component","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"890d9dbe394a830ebba3d25f6a41c1d250eee05287d274568caba31924951953","st":[76,790,3],"unstructured":"no","semantic_type_hint":"version"} */ pub revision: u64,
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
"group#9bf435f2d1d7d805d51d30a9b09959448903bfd70a9351439cf929c766d280a8":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_977a3746f2ab4b789b86d8eb_structured-v3_3","chunk_sha256":"4fb32ed32c0a1f46007c8536d3f64cebeec497746be5c7cb1d3f1220ba54641c","source_sha256":"03b5f397d4b970a7ee33c7c1181f0d9384d24de9ee3cff091ce3aae7215f4364","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/ia/ia-4.md","version_id":"ver_977a3746f2ab4b789b86d8eb"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":360,"context":"structural_metadata","pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"9bf435f2d1d7d805d51d30a9b09959448903bfd70a9351439cf929c766d280a8","st":[57,900,3],"unstructured":"yes","targets":["method_result:create_unix_socket#/methods/create_unix_socket/returns/$defs/SharedRegistration/properties/id","method_result:list_registrations#/methods/list_registrations/returns/$defs/SharedRegistration/properties/id","state#/fields/registrations/field_type/array/object/id"]},
"group#4dc3d87935b11c1645f1060c1a783dbd8eb6d45959a1810dfddbcc81d535a231":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"application_component","ip":[40,970],"pii":[250,750]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4dc3d87935b11c1645f1060c1a783dbd8eb6d45959a1810dfddbcc81d535a231","st":[57,520,3],"unstructured":"yes","targets":["method_result:create_unix_socket#/methods/create_unix_socket/returns/$defs/SharedRegistration/properties/name","method_result:list_registrations#/methods/list_registrations/returns/$defs/SharedRegistration/properties/name"]},
"group#fa07bdc62d8c94dbc510979f2811b4d7da4a1b818e07f8a13087fbcc2b162bad":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fa07bdc62d8c94dbc510979f2811b4d7da4a1b818e07f8a13087fbcc2b162bad","st":[3,700,3],"unstructured":"yes","targets":["method_result:create_unix_socket#/methods/create_unix_socket/returns/$defs/SharedRegistration/properties/ports","method_result:list_registrations#/methods/list_registrations/returns/$defs/SharedRegistration/properties/ports","state#/fields/registrations/field_type/array/object/ports"]},
"group#948d63ac460e738379abaa4bf06020b5dbe065e821ba9f4bd456398e8a21df60":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"948d63ac460e738379abaa4bf06020b5dbe065e821ba9f4bd456398e8a21df60","st":[66,440,3],"unstructured":"yes","targets":["method_result:create_unix_socket#/methods/create_unix_socket/returns/$defs/SharedRegistration/properties/protocol","method_result:list_registrations#/methods/list_registrations/returns/$defs/SharedRegistration/properties/protocol"]},
"group#837a677a03113e0558d4f7d628be083538e4645125e2f004d30f31e7b581e8c6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"structural_metadata","ip":[0,1000],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"837a677a03113e0558d4f7d628be083538e4645125e2f004d30f31e7b581e8c6","st":[68,960,1],"unstructured":"yes","targets":["method_result:create_unix_socket#/methods/create_unix_socket/returns/$defs/SharedRegistration/properties/created_at","method_result:list_registrations#/methods/list_registrations/returns/$defs/SharedRegistration/properties/created_at"]},
"group#81a29e7519c9a996fb09efd76493c2ca7ec957ad9f4f496e36ef99bee9901c57":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"structural_metadata","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"81a29e7519c9a996fb09efd76493c2ca7ec957ad9f4f496e36ef99bee9901c57","st":[68,960,1],"unstructured":"yes","targets":["method_result:create_unix_socket#/methods/create_unix_socket/returns/$defs/SharedRegistration/properties/updated_at","method_result:list_registrations#/methods/list_registrations/returns/$defs/SharedRegistration/properties/updated_at"]},
"group#6efbed9ccca8aaff6b8e562bd0e035b6f47b84832d6e88782e9a128c5277b945":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"infrastructure","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"6efbed9ccca8aaff6b8e562bd0e035b6f47b84832d6e88782e9a128c5277b945","st":[22,970,3],"unstructured":"yes","targets":["method_result:get_config#/methods/get_config/returns/$defs/SharedUnixSocketConfig/properties/shared_socket"]},
"group#1804c9f03ddf649ec92689e22e8e0c53d1a662d4f61b109d7743bb5629be6b6b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"application_component","ip":[20,980],"pii":[380,630]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1804c9f03ddf649ec92689e22e8e0c53d1a662d4f61b109d7743bb5629be6b6b","st":[24,350,3],"unstructured":"yes","targets":["method_result:get_config#/methods/get_config/returns/$defs/SharedUnixSocketConfig/properties/listener_owner"]},
"group#bc19992533c920fe5748d4a8fddac96221015ca6ff28f7ceb917ed4c038e88cc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"application_component","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bc19992533c920fe5748d4a8fddac96221015ca6ff28f7ceb917ed4c038e88cc","st":[8,990,3],"unstructured":"no","targets":["method_result:get_config#/methods/get_config/returns/$defs/SharedUnixSocketConfig/properties/registration_count"]},
"group#890d9dbe394a830ebba3d25f6a41c1d250eee05287d274568caba31924951953":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"application_component","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"890d9dbe394a830ebba3d25f6a41c1d250eee05287d274568caba31924951953","st":[76,790,3],"unstructured":"no","targets":["method_result:get_config#/methods/get_config/returns/$defs/SharedUnixSocketConfig/properties/revision"]},
"group#06e55e0d4d445f1ca24bec4139d9533e37fdd1d290437cfbe8fa25d24522e593":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[20,980],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"06e55e0d4d445f1ca24bec4139d9533e37fdd1d290437cfbe8fa25d24522e593","st":[3,990,3],"unstructured":"yes","targets":["state#/fields/registrations"]},
"group#d55acd204ddf6f077cab833ba5623319ef541ae94f7eec545c54dba12be06c81":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"structural_metadata","ip":[20,990],"pii":[120,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d55acd204ddf6f077cab833ba5623319ef541ae94f7eec545c54dba12be06c81","st":[65,860,3],"unstructured":"yes","targets":["state#/fields/registrations/field_type/array"]},
"group#edafff94218e350173bb564e64a53948c7af2d8708bb09894f3ef4ee2f561765":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"structural_metadata","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"edafff94218e350173bb564e64a53948c7af2d8708bb09894f3ef4ee2f561765","st":[68,960,1],"unstructured":"yes","targets":["state#/fields/registrations/field_type/array/object/created_at"]},
"group#c425f9b13e704cd8dda24a8eaa29977b5ab506b065d49e4c3b98e54262223ce6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"application_component","ip":[60,950],"pii":[160,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c425f9b13e704cd8dda24a8eaa29977b5ab506b065d49e4c3b98e54262223ce6","st":[66,540,3],"unstructured":"yes","targets":["state#/fields/registrations/field_type/array/object/name"]},
"group#7fa746de6493f88027c9451456f62e40e62b90052acb779d81a83cdbe285cb1b":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_c975e34eb8757ad80f40a5a0_structured-v3_9","chunk_sha256":"b50b3ecee3e2665f3cfa32bfbd3edcbd97e1bee53501d54da425d584681dca5f","source_sha256":"c02062bbc6f5092012286cbc6161b643eb6aecfbb918cb5790be777860da2c11","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_poam_schema.json","version_id":"ver_c975e34eb8757ad80f40a5a0"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":620,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"7fa746de6493f88027c9451456f62e40e62b90052acb779d81a83cdbe285cb1b","st":[50,700,3],"unstructured":"unresolved","targets":["state#/fields/registrations/field_type/array/object/ports/field_type/array"]},
"group#4a0db70d7fa12cb6d360384990629f8f4a0cc9e793fa354a433787304d1bae53":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"4a0db70d7fa12cb6d360384990629f8f4a0cc9e793fa354a433787304d1bae53","st":[66,480,3],"unstructured":"yes","targets":["state#/fields/registrations/field_type/array/object/protocol"]},
"group#d295c30cb404983beabf3a9446eb305056c95fbcf69c9769599ac8d7fb4dbd66":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"structural_metadata","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"d295c30cb404983beabf3a9446eb305056c95fbcf69c9769599ac8d7fb4dbd66","st":[68,960,1],"unstructured":"yes","targets":["state#/fields/registrations/field_type/array/object/updated_at"]},
"group#ab85d7cba7fc679f84fad3ab97d44c45588143a817327f2e125cb6c542f0f015":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"infrastructure","ip":[20,980],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ab85d7cba7fc679f84fad3ab97d44c45588143a817327f2e125cb6c542f0f015","st":[65,1000,2],"unstructured":"no","targets":["method_input:create_unix_socket#/methods/create_unix_socket/args"]},
"group#70c0c30dceab187399023463144a4d3921bb900f52ae41e9612e0e00f5dab637":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"code_schema","ip":[30,980],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"70c0c30dceab187399023463144a4d3921bb900f52ae41e9612e0e00f5dab637","st":[58,1000,2],"unstructured":"no","targets":["method_input:create_unix_socket#/methods/create_unix_socket/args/additionalProperties"]},
"group#b50bb95df0ed622b597a4683a1a87874e635d551c48402e854d8937b386f8cf6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"infrastructure","ip":[40,960],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b50bb95df0ed622b597a4683a1a87874e635d551c48402e854d8937b386f8cf6","st":[57,350,3],"unstructured":"yes","targets":["method_input:create_unix_socket#/methods/create_unix_socket/args/properties/name"]},
"group#8abd908f361d0a14322478426d02c63286dea85b8a2753df5cc2fea552b49060":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_da610c8e1689cfaee8c9e933_structured-v3_1420","chunk_sha256":"d4c3e731f051c4659f4680aeb7bf648386cfb4bd6a31afebfcecbfccca5aab9f","source_sha256":"694a5a3ea7bf1f78af112f5634af33fca9c22f6044c2bc824565876e5126e893","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-172/rev3/json/NIST_SP800-172_rev3_catalog.json","version_id":"ver_da610c8e1689cfaee8c9e933"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":660,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"8abd908f361d0a14322478426d02c63286dea85b8a2753df5cc2fea552b49060","st":[3,840,3],"unstructured":"unresolved","targets":["method_input:create_unix_socket#/methods/create_unix_socket/args/properties/ports"]},
"group#105097b488c571952c25f748c2a9e2f1e388d3ecb86715882c96c3165ed42960":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"infrastructure","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"105097b488c571952c25f748c2a9e2f1e388d3ecb86715882c96c3165ed42960","st":[50,990,3],"unstructured":"no","targets":["method_input:create_unix_socket#/methods/create_unix_socket/args/properties/ports/items"]},
"group#b38f81e96700c804564f5d9d0f584494a27aff9a97010d5affa72ddea303f59b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"code_schema","ip":[20,980],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b38f81e96700c804564f5d9d0f584494a27aff9a97010d5affa72ddea303f59b","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:create_unix_socket#/methods/create_unix_socket/returns"]},
"group#2f1b1329907b86d832af8884b57ef6a087b88f3be9c1833ad977a3f2b34996d4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"code_schema","ip":[30,980],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2f1b1329907b86d832af8884b57ef6a087b88f3be9c1833ad977a3f2b34996d4","st":[65,850,3],"unstructured":"unresolved","targets":["method_result:create_unix_socket#/methods/create_unix_socket/returns/$defs/SharedRegistration","method_result:list_registrations#/methods/list_registrations/returns/$defs/SharedRegistration"]},
"group#601e1f5d836cd078c6e4753cb30b130e608518b9b4cc80cacc9ee2f9cd454b40":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"code_schema","ip":[20,980],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"601e1f5d836cd078c6e4753cb30b130e608518b9b4cc80cacc9ee2f9cd454b40","st":[58,1000,2],"unstructured":"no","targets":["method_result:create_unix_socket#/methods/create_unix_socket/returns/$defs/SharedRegistration/additionalProperties","method_result:list_registrations#/methods/list_registrations/returns/$defs/SharedRegistration/additionalProperties"]},
"group#d73cc91645e05df318b60e99e91a2cf64283e9f9ffb3d5dfe41f996d4de8a19b":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_872ff7a74733823b2000088d_structured-v3_16","chunk_sha256":"d03414c9bfe5ced889001e8a6c8c9672a8b99cd5e5106f2cea828d1f68ccd8bb","source_sha256":"3027ffb23ba94a8ca4e43ce9417cf2b02f27b7c36d8a4ead8fe2905483c6d10a","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_ssp_schema.json","version_id":"ver_872ff7a74733823b2000088d"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"d73cc91645e05df318b60e99e91a2cf64283e9f9ffb3d5dfe41f996d4de8a19b","st":[50,990,3],"unstructured":"no","targets":["method_result:create_unix_socket#/methods/create_unix_socket/returns/$defs/SharedRegistration/properties/ports/items","method_result:list_registrations#/methods/list_registrations/returns/$defs/SharedRegistration/properties/ports/items"]},
"group#e38fd007fa995961dfa675c80cbd5940cb88c24e8bbcdde9685c36f63b5a82f8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"e38fd007fa995961dfa675c80cbd5940cb88c24e8bbcdde9685c36f63b5a82f8","st":[1,1000,3],"unstructured":"no","targets":["method_result:create_unix_socket#/methods/create_unix_socket/returns/properties/changed"]},
"group#6e482a755e3e5c1bec1ccb5751196f020f40e25fe4940a7034b5351e2a48f16b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"6e482a755e3e5c1bec1ccb5751196f020f40e25fe4940a7034b5351e2a48f16b","st":[1,1000,3],"unstructured":"no","targets":["method_result:create_unix_socket#/methods/create_unix_socket/returns/properties/created"]},
"group#dd33d3d56ca0f88c9dd8f5f3dd19bad55ac672455b604e60f4b5d17622263822":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[20,980],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"dd33d3d56ca0f88c9dd8f5f3dd19bad55ac672455b604e60f4b5d17622263822","st":[65,760,3],"unstructured":"unresolved","targets":["method_result:create_unix_socket#/methods/create_unix_socket/returns/properties/registration"]},
"group#b63b455f2ea4c6821f57b59588b708c8fd82cdbdb29a03f28c1f7c09dcd25cc5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"structural_metadata","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b63b455f2ea4c6821f57b59588b708c8fd82cdbdb29a03f28c1f7c09dcd25cc5","st":[76,710,3],"unstructured":"no","targets":["method_result:create_unix_socket#/methods/create_unix_socket/returns/properties/revision"]},
"group#16631d5d93e1dbfe75c49ddcd0a8cd45e27d21f6d6f470317f98726420499503":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"infrastructure","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"16631d5d93e1dbfe75c49ddcd0a8cd45e27d21f6d6f470317f98726420499503","st":[40,1000,2],"unstructured":"no","targets":["method_input:get_config#/methods/get_config/args"]},
"group#c77d1978eefaa346e586f32935c114b2204031c9beb7eea02a5c547474598101":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"application_component","ip":[30,980],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c77d1978eefaa346e586f32935c114b2204031c9beb7eea02a5c547474598101","st":[65,1000,2],"unstructured":"yes","targets":["method_result:get_config#/methods/get_config/returns"]},
"group#8559c74fe1ef7286b6b834056de65acc90a981ef0b3a32ef5c765c3aadb63fcc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"application_component","ip":[40,970],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"8559c74fe1ef7286b6b834056de65acc90a981ef0b3a32ef5c765c3aadb63fcc","st":[65,850,3],"unstructured":"unresolved","targets":["method_result:get_config#/methods/get_config/returns/$defs/SharedUnixSocketConfig"]},
"group#c81626a297a9282d42355c3f9803b08d174fb5137dbe5712e378fa5b4c0ff382":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"application_component","ip":[40,970],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"c81626a297a9282d42355c3f9803b08d174fb5137dbe5712e378fa5b4c0ff382","st":[65,810,3],"unstructured":"unresolved","targets":["method_result:get_config#/methods/get_config/returns/properties/config"]},
"group#0180af16b61c269a7877a00bef59a8595e563855bbaa39de1b7d0dea51a7dd0d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0180af16b61c269a7877a00bef59a8595e563855bbaa39de1b7d0dea51a7dd0d","st":[40,1000,2],"unstructured":"no","targets":["method_input:list_registrations#/methods/list_registrations/args"]},
"group#f5fb83b5a1a8225d39202e6469f738c07e32d637b46d70a2af879b00cce1f56d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"infrastructure","ip":[10,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f5fb83b5a1a8225d39202e6469f738c07e32d637b46d70a2af879b00cce1f56d","st":[65,1000,2],"unstructured":"yes","targets":["method_result:list_registrations#/methods/list_registrations/returns"]},
"group#cb8f9890f595befb8999d4cd9568aa04281358097004402a7fcfc6b6b758456e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"infrastructure","ip":[20,990],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"cb8f9890f595befb8999d4cd9568aa04281358097004402a7fcfc6b6b758456e","st":[3,990,3],"unstructured":"yes","targets":["method_result:list_registrations#/methods/list_registrations/returns/properties/registrations"]},
"group#3c411b6f5f93cb78a8cee7be9260114fe1a86671b771edad0add34bcd2271ce2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"infrastructure","ip":[20,980],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3c411b6f5f93cb78a8cee7be9260114fe1a86671b771edad0add34bcd2271ce2","st":[59,1000,2],"unstructured":"unresolved","targets":["method_result:list_registrations#/methods/list_registrations/returns/properties/registrations/items"]},
"group#eab3423f6c1042a230f18cc8286b89066aab803d8854819e84c4568aa1b4617f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"structural_metadata","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"eab3423f6c1042a230f18cc8286b89066aab803d8854819e84c4568aa1b4617f","st":[76,900,3],"unstructured":"no","targets":["method_result:list_registrations#/methods/list_registrations/returns/properties/revision"]}
}"####,
    }
}
// End source-owned Jev field context.
