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
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_977a3746f2ab4b789b86d8eb_structured-v3_3","chunk_sha256":"4fb32ed32c0a1f46007c8536d3f64cebeec497746be5c7cb1d3f1220ba54641c","source_sha256":"03b5f397d4b970a7ee33c7c1181f0d9384d24de9ee3cff091ce3aae7215f4364","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/ia/ia-4.md","version_id":"ver_977a3746f2ab4b789b86d8eb"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":360,"context":"structural_metadata","pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"44bebaf3ffc9f69fed3b91aec80813eb271757411b11bac38c8560367e0138fd","st":[57,900,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Stable across updates to the same registration name.
    #[schemars(extend("x-oscal-subid" = "obs.service.shared-unix-socket.registration.id@v1"))]
    pub id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"application_component","ip":[40,970],"pii":[250,750]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7147419b71a4e2191094685538e65ffd2c73994d885ffe580edb0c9c80e6949b","st":[57,520,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[schemars(extend("x-oscal-subid" = "mut.service.shared-unix-socket.registration.name@v1"))]
    pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e77ea6b0ed27eabd7b4efb450cfa9bf498a25456abe1f7e559333f4d38e1e203","st":[3,700,3],"unstructured":"yes","semantic_type_hint":"collection"} */ /// Recorded metadata only; this plugin opens no ports.
    #[schemars(extend("x-oscal-subid" = "mut.service.shared-unix-socket.registration.ports@v1"))]
    pub ports: Vec<u16>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"883477cbd43c569279826224830765d88935b4ce66597ab8da4f2a2efda602ab","st":[66,440,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ #[serde(default = "default_protocol")]
    #[schemars(extend("x-oscal-subid" = "obs.service.shared-unix-socket.registration.protocol@v1"))]
    pub protocol: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"structural_metadata","ip":[0,1000],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"685e5a97e479d1af248e549de74ff589eb587aa538d36ab091920de7e5df2757","st":[68,960,1],"unstructured":"yes","semantic_type_hint":"timestamp"} */ pub created_at: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"structural_metadata","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"c531ac2bc8606f3f37a33f5d51a4fd5fbfd0a613ef44debc6ef12bbac89fb998","st":[68,960,1],"unstructured":"yes","semantic_type_hint":"timestamp"} */ pub updated_at: String,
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"infrastructure","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"7f608db80cb7e52e6d9ab99070c1efa61cdb21cb51b76ecdc5416f58adfae12f","st":[22,970,3],"unstructured":"yes","semantic_type_hint":"file_path"} */ /// Exact listener path supplied by bridge startup.
    pub shared_socket: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"application_component","ip":[20,980],"pii":[380,630]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5c89ec7e6a0b70ac024e6ac03e698a14810fdea0ae8946206f1b61822b1849f2","st":[24,350,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub listener_owner: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"application_component","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0d0433262e74dab8c56f4d0dfff5e466597032b6f71f2eb59360fd92bc597230","st":[8,990,3],"unstructured":"no","semantic_type_hint":"count"} */ pub registration_count: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"application_component","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"af01701f058dc8106f912706f76d60912ae0c8916737a3c4d45e7ac8b9a5c033","st":[76,790,3],"unstructured":"no","semantic_type_hint":"version"} */ pub revision: u64,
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
"group#44bebaf3ffc9f69fed3b91aec80813eb271757411b11bac38c8560367e0138fd":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_977a3746f2ab4b789b86d8eb_structured-v3_3","chunk_sha256":"4fb32ed32c0a1f46007c8536d3f64cebeec497746be5c7cb1d3f1220ba54641c","source_sha256":"03b5f397d4b970a7ee33c7c1181f0d9384d24de9ee3cff091ce3aae7215f4364","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/ia/ia-4.md","version_id":"ver_977a3746f2ab4b789b86d8eb"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":360,"context":"structural_metadata","pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"44bebaf3ffc9f69fed3b91aec80813eb271757411b11bac38c8560367e0138fd","st":[57,900,3],"unstructured":"yes","targets":["method_result:create_unix_socket#/methods/create_unix_socket/returns/$defs/SharedRegistration/properties/id","method_result:list_registrations#/methods/list_registrations/returns/$defs/SharedRegistration/properties/id","state#/fields/registrations/field_type/array/object/id"]},
"group#7147419b71a4e2191094685538e65ffd2c73994d885ffe580edb0c9c80e6949b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"application_component","ip":[40,970],"pii":[250,750]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7147419b71a4e2191094685538e65ffd2c73994d885ffe580edb0c9c80e6949b","st":[57,520,3],"unstructured":"yes","targets":["method_result:create_unix_socket#/methods/create_unix_socket/returns/$defs/SharedRegistration/properties/name","method_result:list_registrations#/methods/list_registrations/returns/$defs/SharedRegistration/properties/name"]},
"group#e77ea6b0ed27eabd7b4efb450cfa9bf498a25456abe1f7e559333f4d38e1e203":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e77ea6b0ed27eabd7b4efb450cfa9bf498a25456abe1f7e559333f4d38e1e203","st":[3,700,3],"unstructured":"yes","targets":["method_result:create_unix_socket#/methods/create_unix_socket/returns/$defs/SharedRegistration/properties/ports","method_result:list_registrations#/methods/list_registrations/returns/$defs/SharedRegistration/properties/ports","state#/fields/registrations/field_type/array/object/ports"]},
"group#883477cbd43c569279826224830765d88935b4ce66597ab8da4f2a2efda602ab":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"883477cbd43c569279826224830765d88935b4ce66597ab8da4f2a2efda602ab","st":[66,440,3],"unstructured":"yes","targets":["method_result:create_unix_socket#/methods/create_unix_socket/returns/$defs/SharedRegistration/properties/protocol","method_result:list_registrations#/methods/list_registrations/returns/$defs/SharedRegistration/properties/protocol"]},
"group#685e5a97e479d1af248e549de74ff589eb587aa538d36ab091920de7e5df2757":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"structural_metadata","ip":[0,1000],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"685e5a97e479d1af248e549de74ff589eb587aa538d36ab091920de7e5df2757","st":[68,960,1],"unstructured":"yes","targets":["method_result:create_unix_socket#/methods/create_unix_socket/returns/$defs/SharedRegistration/properties/created_at","method_result:list_registrations#/methods/list_registrations/returns/$defs/SharedRegistration/properties/created_at"]},
"group#c531ac2bc8606f3f37a33f5d51a4fd5fbfd0a613ef44debc6ef12bbac89fb998":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"structural_metadata","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"c531ac2bc8606f3f37a33f5d51a4fd5fbfd0a613ef44debc6ef12bbac89fb998","st":[68,960,1],"unstructured":"yes","targets":["method_result:create_unix_socket#/methods/create_unix_socket/returns/$defs/SharedRegistration/properties/updated_at","method_result:list_registrations#/methods/list_registrations/returns/$defs/SharedRegistration/properties/updated_at"]},
"group#7f608db80cb7e52e6d9ab99070c1efa61cdb21cb51b76ecdc5416f58adfae12f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"infrastructure","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"7f608db80cb7e52e6d9ab99070c1efa61cdb21cb51b76ecdc5416f58adfae12f","st":[22,970,3],"unstructured":"yes","targets":["method_result:get_config#/methods/get_config/returns/$defs/SharedUnixSocketConfig/properties/shared_socket"]},
"group#5c89ec7e6a0b70ac024e6ac03e698a14810fdea0ae8946206f1b61822b1849f2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"application_component","ip":[20,980],"pii":[380,630]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5c89ec7e6a0b70ac024e6ac03e698a14810fdea0ae8946206f1b61822b1849f2","st":[24,350,3],"unstructured":"yes","targets":["method_result:get_config#/methods/get_config/returns/$defs/SharedUnixSocketConfig/properties/listener_owner"]},
"group#0d0433262e74dab8c56f4d0dfff5e466597032b6f71f2eb59360fd92bc597230":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"application_component","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0d0433262e74dab8c56f4d0dfff5e466597032b6f71f2eb59360fd92bc597230","st":[8,990,3],"unstructured":"no","targets":["method_result:get_config#/methods/get_config/returns/$defs/SharedUnixSocketConfig/properties/registration_count"]},
"group#af01701f058dc8106f912706f76d60912ae0c8916737a3c4d45e7ac8b9a5c033":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"application_component","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"af01701f058dc8106f912706f76d60912ae0c8916737a3c4d45e7ac8b9a5c033","st":[76,790,3],"unstructured":"no","targets":["method_result:get_config#/methods/get_config/returns/$defs/SharedUnixSocketConfig/properties/revision"]},
"group#9436dab5b29aa66f3b9c8549e4751f523cde0545839a44c8382790d8021c7ce8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[20,980],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9436dab5b29aa66f3b9c8549e4751f523cde0545839a44c8382790d8021c7ce8","st":[3,990,3],"unstructured":"yes","targets":["state#/fields/registrations"]},
"group#5d221647199d9365a1132b357b8529fe0a34f4a3a562aec2f08929547460cb14":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"structural_metadata","ip":[20,990],"pii":[120,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5d221647199d9365a1132b357b8529fe0a34f4a3a562aec2f08929547460cb14","st":[65,860,3],"unstructured":"yes","targets":["state#/fields/registrations/field_type/array"]},
"group#400f8c25a98ed2d2b9171796943636b76685ac9ac02f3f784d896a87f644a752":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"structural_metadata","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"400f8c25a98ed2d2b9171796943636b76685ac9ac02f3f784d896a87f644a752","st":[68,960,1],"unstructured":"yes","targets":["state#/fields/registrations/field_type/array/object/created_at"]},
"group#e57432ebff78f974fb6f1b8e1d9d91538b1b9a9357f5801126877a15c3a2bd73":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"application_component","ip":[60,950],"pii":[160,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e57432ebff78f974fb6f1b8e1d9d91538b1b9a9357f5801126877a15c3a2bd73","st":[66,540,3],"unstructured":"yes","targets":["state#/fields/registrations/field_type/array/object/name"]},
"group#df7723f1a04db401c3e658f9ce923c58fad07bc6b6aa2cbcd127363175209e75":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_c975e34eb8757ad80f40a5a0_structured-v3_9","chunk_sha256":"b50b3ecee3e2665f3cfa32bfbd3edcbd97e1bee53501d54da425d584681dca5f","source_sha256":"c02062bbc6f5092012286cbc6161b643eb6aecfbb918cb5790be777860da2c11","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_poam_schema.json","version_id":"ver_c975e34eb8757ad80f40a5a0"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":620,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"df7723f1a04db401c3e658f9ce923c58fad07bc6b6aa2cbcd127363175209e75","st":[50,700,3],"unstructured":"unresolved","targets":["state#/fields/registrations/field_type/array/object/ports/field_type/array"]},
"group#5d42883ef8c3caec7470bc202956dfbdbeb747086c5208205fc25784d204fa78":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"5d42883ef8c3caec7470bc202956dfbdbeb747086c5208205fc25784d204fa78","st":[66,480,3],"unstructured":"yes","targets":["state#/fields/registrations/field_type/array/object/protocol"]},
"group#e6ba9526d9ab86ae0776cb23cf7a8771da7d634c0d6653439b427a44c8e790fe":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"structural_metadata","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"e6ba9526d9ab86ae0776cb23cf7a8771da7d634c0d6653439b427a44c8e790fe","st":[68,960,1],"unstructured":"yes","targets":["state#/fields/registrations/field_type/array/object/updated_at"]},
"group#ca0ee393abf0473f251644b52705cced2b0810dd0c44d7d42a115e8d19fd198b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"infrastructure","ip":[20,980],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ca0ee393abf0473f251644b52705cced2b0810dd0c44d7d42a115e8d19fd198b","st":[65,1000,2],"unstructured":"no","targets":["method_input:create_unix_socket#/methods/create_unix_socket/args"]},
"group#cc780c74801c1ad759106839a2c2889dcb300b75111685b11e44fbce0f100dff":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"code_schema","ip":[30,980],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"cc780c74801c1ad759106839a2c2889dcb300b75111685b11e44fbce0f100dff","st":[58,1000,2],"unstructured":"no","targets":["method_input:create_unix_socket#/methods/create_unix_socket/args/additionalProperties"]},
"group#ef39ded17538f8e01befab5b448471e796873644b34b05258586cf45fba86efa":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"infrastructure","ip":[40,960],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ef39ded17538f8e01befab5b448471e796873644b34b05258586cf45fba86efa","st":[57,350,3],"unstructured":"yes","targets":["method_input:create_unix_socket#/methods/create_unix_socket/args/properties/name"]},
"group#01430009f4fa9f7aa1a5740952a29b2284cea7643eb743ab405ea4d765f3c4bc":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_da610c8e1689cfaee8c9e933_structured-v3_1420","chunk_sha256":"d4c3e731f051c4659f4680aeb7bf648386cfb4bd6a31afebfcecbfccca5aab9f","source_sha256":"694a5a3ea7bf1f78af112f5634af33fca9c22f6044c2bc824565876e5126e893","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-172/rev3/json/NIST_SP800-172_rev3_catalog.json","version_id":"ver_da610c8e1689cfaee8c9e933"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":660,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"01430009f4fa9f7aa1a5740952a29b2284cea7643eb743ab405ea4d765f3c4bc","st":[3,840,3],"unstructured":"unresolved","targets":["method_input:create_unix_socket#/methods/create_unix_socket/args/properties/ports"]},
"group#13d3251f9a72adbf73c6fba2b8321f7efc29d664328495e77e86ce507f762790":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"infrastructure","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"13d3251f9a72adbf73c6fba2b8321f7efc29d664328495e77e86ce507f762790","st":[50,990,3],"unstructured":"no","targets":["method_input:create_unix_socket#/methods/create_unix_socket/args/properties/ports/items"]},
"group#599dca29cb0aa92ad926b6d841abce8703d8b93177254af8dc3dea58ef726ed3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"code_schema","ip":[20,980],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"599dca29cb0aa92ad926b6d841abce8703d8b93177254af8dc3dea58ef726ed3","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:create_unix_socket#/methods/create_unix_socket/returns"]},
"group#6e129c90ff3aa5200d5f25fa22a2de79048f50d3e8f76e476e5c671e7745ef9b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"code_schema","ip":[30,980],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6e129c90ff3aa5200d5f25fa22a2de79048f50d3e8f76e476e5c671e7745ef9b","st":[65,850,3],"unstructured":"unresolved","targets":["method_result:create_unix_socket#/methods/create_unix_socket/returns/$defs/SharedRegistration","method_result:list_registrations#/methods/list_registrations/returns/$defs/SharedRegistration"]},
"group#3a5625b87c2aa5b5aff818f1fa6c92a34a84cc575a16a55b04c9cac0a696ef8b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"code_schema","ip":[20,980],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3a5625b87c2aa5b5aff818f1fa6c92a34a84cc575a16a55b04c9cac0a696ef8b","st":[58,1000,2],"unstructured":"no","targets":["method_result:create_unix_socket#/methods/create_unix_socket/returns/$defs/SharedRegistration/additionalProperties","method_result:list_registrations#/methods/list_registrations/returns/$defs/SharedRegistration/additionalProperties"]},
"group#622e3e9cee57aa5f2e696429ae8ea405caff80d174f46eaed9cd099c72786316":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_872ff7a74733823b2000088d_structured-v3_16","chunk_sha256":"d03414c9bfe5ced889001e8a6c8c9672a8b99cd5e5106f2cea828d1f68ccd8bb","source_sha256":"3027ffb23ba94a8ca4e43ce9417cf2b02f27b7c36d8a4ead8fe2905483c6d10a","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_ssp_schema.json","version_id":"ver_872ff7a74733823b2000088d"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"622e3e9cee57aa5f2e696429ae8ea405caff80d174f46eaed9cd099c72786316","st":[50,990,3],"unstructured":"no","targets":["method_result:create_unix_socket#/methods/create_unix_socket/returns/$defs/SharedRegistration/properties/ports/items","method_result:list_registrations#/methods/list_registrations/returns/$defs/SharedRegistration/properties/ports/items"]},
"group#12f0ba0657c6e0b78aab75b0102e81efc302dbc3dce77d51cd81814259de8c96":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"12f0ba0657c6e0b78aab75b0102e81efc302dbc3dce77d51cd81814259de8c96","st":[1,1000,3],"unstructured":"no","targets":["method_result:create_unix_socket#/methods/create_unix_socket/returns/properties/changed"]},
"group#e13bea4cbce0e9a0fa93cee36f59ff060dfd44c2bac360c31bf9505f14062d2d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"e13bea4cbce0e9a0fa93cee36f59ff060dfd44c2bac360c31bf9505f14062d2d","st":[1,1000,3],"unstructured":"no","targets":["method_result:create_unix_socket#/methods/create_unix_socket/returns/properties/created"]},
"group#5e997210db1c01723a4c49303375fe59efcf2341694d0f2fcf99b8117160c8cc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[20,980],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"5e997210db1c01723a4c49303375fe59efcf2341694d0f2fcf99b8117160c8cc","st":[65,760,3],"unstructured":"unresolved","targets":["method_result:create_unix_socket#/methods/create_unix_socket/returns/properties/registration"]},
"group#ff618446212ef9f02fdabd84e6804e8a556f017883b7e27843955d332c0ebf01":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"structural_metadata","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ff618446212ef9f02fdabd84e6804e8a556f017883b7e27843955d332c0ebf01","st":[76,710,3],"unstructured":"no","targets":["method_result:create_unix_socket#/methods/create_unix_socket/returns/properties/revision"]},
"group#d9bcdec7ed089bf5caedb3aa4ba12124b410561b276f7b903b34ce6353afc979":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"infrastructure","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d9bcdec7ed089bf5caedb3aa4ba12124b410561b276f7b903b34ce6353afc979","st":[40,1000,2],"unstructured":"no","targets":["method_input:get_config#/methods/get_config/args"]},
"group#ce786f5f759c458920a50475985d96d4d41b5b342ef70b5e3131837359674039":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"application_component","ip":[30,980],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ce786f5f759c458920a50475985d96d4d41b5b342ef70b5e3131837359674039","st":[65,1000,2],"unstructured":"yes","targets":["method_result:get_config#/methods/get_config/returns"]},
"group#9c8f8cfcceaa5142034f6268af835264c7d25b72fe758e331cb5de25c966cd3b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"application_component","ip":[40,970],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"9c8f8cfcceaa5142034f6268af835264c7d25b72fe758e331cb5de25c966cd3b","st":[65,850,3],"unstructured":"unresolved","targets":["method_result:get_config#/methods/get_config/returns/$defs/SharedUnixSocketConfig"]},
"group#4556f39b5fae6b2663a8493bac3e61230af164d94e7f62d75c09c6e6d50322c8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"application_component","ip":[40,970],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"4556f39b5fae6b2663a8493bac3e61230af164d94e7f62d75c09c6e6d50322c8","st":[65,810,3],"unstructured":"unresolved","targets":["method_result:get_config#/methods/get_config/returns/properties/config"]},
"group#59bd5426086fe4dcd3b6eb63ca167c249ead3764afb0c79661da6a609d889404":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"59bd5426086fe4dcd3b6eb63ca167c249ead3764afb0c79661da6a609d889404","st":[40,1000,2],"unstructured":"no","targets":["method_input:list_registrations#/methods/list_registrations/args"]},
"group#e7d9ff036ad274ea8909491cab4f42d1e9de9fc7914afd5815335bede1425b9a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"infrastructure","ip":[10,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e7d9ff036ad274ea8909491cab4f42d1e9de9fc7914afd5815335bede1425b9a","st":[65,1000,2],"unstructured":"yes","targets":["method_result:list_registrations#/methods/list_registrations/returns"]},
"group#8a01b882d84531e7a687b23d8257b28ee455054c7932ff900c8c63dddd786231":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"infrastructure","ip":[20,990],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8a01b882d84531e7a687b23d8257b28ee455054c7932ff900c8c63dddd786231","st":[3,990,3],"unstructured":"yes","targets":["method_result:list_registrations#/methods/list_registrations/returns/properties/registrations"]},
"group#27ace02b6f74ad07a59e6c77631bd8105f017018dad426b0860608a12f646694":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"infrastructure","ip":[20,980],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"27ace02b6f74ad07a59e6c77631bd8105f017018dad426b0860608a12f646694","st":[59,1000,2],"unstructured":"unresolved","targets":["method_result:list_registrations#/methods/list_registrations/returns/properties/registrations/items"]},
"group#56c4c5fb8afdf09bc085a30752e811a0325be76154841855469b915fac7a630c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"structural_metadata","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"56c4c5fb8afdf09bc085a30752e811a0325be76154841855469b915fac7a630c","st":[76,900,3],"unstructured":"no","targets":["method_result:list_registrations#/methods/list_registrations/returns/properties/revision"]}
}"####,
    }
}
// End source-owned Jev field context.
