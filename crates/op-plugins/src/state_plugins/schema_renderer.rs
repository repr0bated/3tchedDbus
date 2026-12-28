//! Deterministic schema summaries rendered through the pinned runnable Canvas profile.

use anyhow::Result;
use async_trait::async_trait;
use op_state::{ApplyResult, Checkpoint, DiffMetadata, PluginCapabilities, StateDiff, StatePlugin};
use op_state_store::{CapabilityDecl, PluginSchema, SideEffect};
use serde::{Deserialize, Serialize};
use simd_json::OwnedValue as Value;

#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.software.plugin.schema-renderer.schema@v3"))]
pub struct SchemaRendererState {}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TargetPluginInput {
    pub plugin_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EmptyInput {}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GalleryLookupInput {
    pub gallery_id: String,
    pub rendering_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RenderSchemaOutput {
    pub plugin_id: String,
    pub schema_version: String,
    pub schema_hash: String,
    pub renderer_schema_hash: String,
    pub canvas_profile_id: String,
    pub rendering: serde_json::Value,
    pub field_count: u64,
    pub method_count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ValidateSchemaOutput {
    pub plugin_id: String,
    pub schema_version: String,
    pub schema_hash: String,
    pub renderer_schema_hash: String,
    pub valid: bool,
    pub errors: Vec<String>,
    pub checked_fields: u64,
    pub checked_methods: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GalleryDescription {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"structural_metadata","ip":[30,970],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"05c81782da971236922e68dc4f4e88a7581878ef7cab438599b95e6c706939bc","st":[57,850,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// `workspace` always selects the verified caller's Gemma workspace.
    pub gallery_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"code_schema","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"85d4505da8fb375a41630ca17af620339a6f99dc64a8ce0a6414ea61998a592c","st":[76,590,3],"unstructured":"no","semantic_type_hint":"unknown"} */ pub document_revision: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"code_schema","ip":[40,960],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"1ac52b229b7f749a20fa2fbd7f6885db692ba1bb91e52197088d37ae8bdcfd8a","st":[26,1000,3],"unstructured":"yes","semantic_type_hint":"hash_digest"} */ pub renderer_schema_hash: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"structural_metadata","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"1e5bda316123749a4effcd98f1e396c81c9701eb82537d648ef1850de2145ad2","st":[8,930,3],"unstructured":"no","semantic_type_hint":"count"} */ pub rendering_count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListGalleriesOutput {
    pub galleries: Vec<GalleryDescription>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetRenderingOutput {
    pub gallery_id: String,
    pub rendering: Option<super::gemma_brain::workspace::UiSpecRecord>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"code_schema","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cb204cd7130b28525e7c4f7c7c960190cac831b7a63e56977f8cda141105e3cd","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// Stale artifacts can be inspected but cannot be rendered or promoted.
    pub render_admitted: bool,
}

pub struct SchemaRendererPlugin;

impl Default for SchemaRendererPlugin {
    fn default() -> Self {
        Self
    }
}

impl SchemaRendererPlugin {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl StatePlugin for SchemaRendererPlugin {
    fn name(&self) -> &str {
        "schema_renderer"
    }
    fn version(&self) -> &str {
        "3.0.0"
    }
    fn schema(&self) -> Option<PluginSchema> {
        Some(
            schema_renderer_schema()
                .subsidiary(|capability| matches!(capability, "schema_renderer.read")),
        )
    }
    async fn calculate_diff(&self, _current: &Value, _desired: &Value) -> Result<StateDiff> {
        Ok(StateDiff {
            plugin: self.name().into(),
            actions: vec![],
            metadata: DiffMetadata {
                timestamp: chrono::Utc::now().timestamp(),
                current_hash: "stateless".into(),
                desired_hash: "stateless".into(),
            },
        })
    }
    async fn apply_state(&self, diff: &StateDiff) -> Result<ApplyResult> {
        anyhow::ensure!(
            diff.actions.is_empty(),
            "schema_renderer has no state mutation surface"
        );
        Ok(ApplyResult {
            success: true,
            changes_applied: vec![],
            errors: vec![],
            checkpoint: None,
        })
    }
    async fn verify_state(&self, desired: &Value) -> Result<bool> {
        Ok(desired == &simd_json::serde::to_owned_value(SchemaRendererState::default())?)
    }
    async fn create_checkpoint(&self) -> Result<Checkpoint> {
        Ok(Checkpoint {
            id: uuid::Uuid::new_v4().to_string(),
            plugin: self.name().into(),
            timestamp: chrono::Utc::now().timestamp(),
            state_snapshot: simd_json::serde::to_owned_value(SchemaRendererState::default())?,
            backend_checkpoint: None,
        })
    }
    async fn rollback(&self, _checkpoint: &Checkpoint) -> Result<()> {
        anyhow::bail!("schema_renderer has no rollback surface")
    }
    fn capabilities(&self) -> PluginCapabilities {
        PluginCapabilities {
            supports_rollback: false,
            supports_checkpoints: true,
            supports_verification: true,
            atomic_operations: false,
        }
    }
}

pub(crate) fn schema_renderer_schema() -> PluginSchema {
    let root = serde_json::to_value(schemars::schema_for!(SchemaRendererState))
        .expect("schema serializes");
    let mut schema = super::schemars_adapter::plugin_schema_from_json(
        "schema_renderer",
        "3.0.0",
        "Pinned PluginSchema rendering and caller-owned Gemma workspace gallery reads",
        &root,
    );
    use super::plugin_scaffold_helpers::method_decl_from_schemars_with_output;
    schema.methods.insert(
        "render_schema".into(),
        method_decl_from_schemars_with_output::<TargetPluginInput, RenderSchemaOutput>(
            "render_schema",
            SideEffect::Read,
            true,
            "schema_renderer.read",
            "obs.service.schema.renderer.render@v2",
        ),
    );
    schema.methods.insert(
        "validate_schema".into(),
        method_decl_from_schemars_with_output::<TargetPluginInput, ValidateSchemaOutput>(
            "validate_schema",
            SideEffect::Read,
            true,
            "schema_renderer.read",
            "obs.service.schema.validate@v2",
        ),
    );
    schema.methods.insert(
        "list_galleries".into(),
        method_decl_from_schemars_with_output::<EmptyInput, ListGalleriesOutput>(
            "list_galleries",
            SideEffect::Read,
            true,
            "schema_renderer.read",
            "obs.service.schema.gallery.list@v3",
        ),
    );
    schema.methods.insert(
        "get_rendering".into(),
        method_decl_from_schemars_with_output::<GalleryLookupInput, GetRenderingOutput>(
            "get_rendering",
            SideEffect::Read,
            true,
            "schema_renderer.read",
            "obs.service.schema.rendering.get@v3",
        ),
    );
    schema.capabilities.insert("schema_renderer.read".into(), CapabilityDecl { id: "schema_renderer.read".into(), description: "Grants deterministic schema reads and caller-owned gallery facades; gallery reads additionally require the exact Gemma workspace grant.".into() });
    schema.dependencies = vec!["json_render".to_owned(), "gemma_brain".to_owned()];
    schema
}

inventory::submit! {
    crate::default_registry::PluginReg::new("schema_renderer", |_ctx| std::sync::Arc::new(SchemaRendererPlugin::new()))
}

// Source-owned Jev field context. Candidate classifications require review.
inventory::submit! {
    op_blob::field_context::PluginFieldContexts {
        plugin_id: "schema_renderer",
        contract_sha256: "3199d01587c98d752a6c41703d1e2878673389b058034ad7215aaf915bb0e848",
        annotations_json: r####"{
"group#05c81782da971236922e68dc4f4e88a7581878ef7cab438599b95e6c706939bc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"structural_metadata","ip":[30,970],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"05c81782da971236922e68dc4f4e88a7581878ef7cab438599b95e6c706939bc","st":[57,850,3],"unstructured":"yes","targets":["method_result:list_galleries#/methods/list_galleries/returns/$defs/GalleryDescription/properties/gallery_id"]},
"group#85d4505da8fb375a41630ca17af620339a6f99dc64a8ce0a6414ea61998a592c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"code_schema","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"85d4505da8fb375a41630ca17af620339a6f99dc64a8ce0a6414ea61998a592c","st":[76,590,3],"unstructured":"no","targets":["method_result:list_galleries#/methods/list_galleries/returns/$defs/GalleryDescription/properties/document_revision"]},
"group#1ac52b229b7f749a20fa2fbd7f6885db692ba1bb91e52197088d37ae8bdcfd8a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"code_schema","ip":[40,960],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"1ac52b229b7f749a20fa2fbd7f6885db692ba1bb91e52197088d37ae8bdcfd8a","st":[26,1000,3],"unstructured":"yes","targets":["method_result:list_galleries#/methods/list_galleries/returns/$defs/GalleryDescription/properties/renderer_schema_hash"]},
"group#1e5bda316123749a4effcd98f1e396c81c9701eb82537d648ef1850de2145ad2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"structural_metadata","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"1e5bda316123749a4effcd98f1e396c81c9701eb82537d648ef1850de2145ad2","st":[8,930,3],"unstructured":"no","targets":["method_result:list_galleries#/methods/list_galleries/returns/$defs/GalleryDescription/properties/rendering_count"]},
"group#cb204cd7130b28525e7c4f7c7c960190cac831b7a63e56977f8cda141105e3cd":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"code_schema","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cb204cd7130b28525e7c4f7c7c960190cac831b7a63e56977f8cda141105e3cd","st":[1,1000,3],"unstructured":"no","targets":["method_result:get_rendering#/methods/get_rendering/returns/properties/render_admitted"]},
"group#2b8fbab40d233730c84237f13770712c3b4a6dbb7d18216fd808c5be0dc18dd0":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"code_schema","ip":[130,870],"pii":[120,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2b8fbab40d233730c84237f13770712c3b4a6dbb7d18216fd808c5be0dc18dd0","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:get_rendering#/methods/get_rendering/args"]},
"group#d841c79a4b1c031194ed69a0adea0e3b07361a7dbca691c476ff66a71496f422":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"code_schema","ip":[170,840],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d841c79a4b1c031194ed69a0adea0e3b07361a7dbca691c476ff66a71496f422","st":[58,1000,2],"unstructured":"no","targets":["method_input:get_rendering#/methods/get_rendering/args/additionalProperties"]},
"group#857f7327559fcdac9953895268eef7da40375b9b973482664f7636377ce44c06":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"structural_metadata","ip":[50,950],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"857f7327559fcdac9953895268eef7da40375b9b973482664f7636377ce44c06","st":[57,950,3],"unstructured":"yes","targets":["method_input:get_rendering#/methods/get_rendering/args/properties/gallery_id"]},
"group#404b9f3d056aa136e3cd2ce0c1b5262ac0f956b6e868080d6954dc07640379d2":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"structural_metadata","ip":[40,970],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"404b9f3d056aa136e3cd2ce0c1b5262ac0f956b6e868080d6954dc07640379d2","st":[57,900,3],"unstructured":"yes","targets":["method_input:get_rendering#/methods/get_rendering/args/properties/rendering_id"]},
"group#973acb98ee436866fc67c9622bbb551f82af31e9bfea1b229d58fa81595dc3ba":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"code_schema","ip":[240,770],"pii":[170,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"973acb98ee436866fc67c9622bbb551f82af31e9bfea1b229d58fa81595dc3ba","st":[65,1000,2],"unstructured":"yes","targets":["method_result:get_rendering#/methods/get_rendering/returns"]},
"group#6cb16b8a5e38d3ac949195519d336d7f828e27fd9f49366337a6d6a59ba2dfdd":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"code_schema","ip":[190,810],"pii":[160,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6cb16b8a5e38d3ac949195519d336d7f828e27fd9f49366337a6d6a59ba2dfdd","st":[65,870,3],"unstructured":"unresolved","targets":["method_result:get_rendering#/methods/get_rendering/returns/$defs/UiSpecRecord"]},
"group#0a54cd588814a17c62ae926d5eddc6aeeb6dc7b3f5bbe8a9ae5fc0b8f2a98cb9":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"code_schema","ip":[70,940],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0a54cd588814a17c62ae926d5eddc6aeeb6dc7b3f5bbe8a9ae5fc0b8f2a98cb9","st":[58,1000,2],"unstructured":"no","targets":["method_result:get_rendering#/methods/get_rendering/returns/$defs/UiSpecRecord/additionalProperties"]},
"group#5641c6527c02eb0deb288b6be6b3301dcad7ddc558a54533a393c2ae9a0b17d1":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_ffff43f05a7a24624fecd1f3_structured-v3_10","chunk_sha256":"e83fbf5a04497d025345729de41ae6a6068405f459f5ffa786a28f3bd9df8fae","source_sha256":"ce95b3b3ea8de87c020ad4a91075241f6f863a77afe212ee828009830d6042d1","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_component_schema.json","version_id":"ver_ffff43f05a7a24624fecd1f3"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"evidence","source_fingerprint":"5641c6527c02eb0deb288b6be6b3301dcad7ddc558a54533a393c2ae9a0b17d1","st":[26,980,3],"unstructured":"yes","targets":["method_result:get_rendering#/methods/get_rendering/returns/$defs/UiSpecRecord/properties/catalog_hash"]},
"group#2b32b0c15af8015253802b8216eea0797dbe3aca9ff668e932340f61c25c48f2":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"structural_metadata","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"2b32b0c15af8015253802b8216eea0797dbe3aca9ff668e932340f61c25c48f2","st":[68,930,3],"unstructured":"no","targets":["method_result:get_rendering#/methods/get_rendering/returns/$defs/UiSpecRecord/properties/created_at"]},
"group#e015c6e05913c413451782b610a627c0e2d6acdb618ec2def8d16b83dbd9f079":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"structural_metadata","ip":[20,980],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"e015c6e05913c413451782b610a627c0e2d6acdb618ec2def8d16b83dbd9f079","st":[57,740,3],"unstructured":"yes","targets":["method_result:get_rendering#/methods/get_rendering/returns/$defs/UiSpecRecord/properties/id"]},
"group#4785ca9d3732c945b58b7ac0ef84766f6d479fc9a8f69b3161f7beb8a3986800":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"structural_metadata","ip":[20,980],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4785ca9d3732c945b58b7ac0ef84766f6d479fc9a8f69b3161f7beb8a3986800","st":[76,780,3],"unstructured":"no","targets":["method_result:get_rendering#/methods/get_rendering/returns/$defs/UiSpecRecord/properties/revision"]},
"group#bc0b1a0dc86b21eef69477340ff9011bae3a907d6fce4592f832d9df36b88560":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"code_schema","ip":[180,830],"pii":[210,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bc0b1a0dc86b21eef69477340ff9011bae3a907d6fce4592f832d9df36b88560","st":[70,520,3],"unstructured":"yes","targets":["method_result:get_rendering#/methods/get_rendering/returns/$defs/UiSpecRecord/properties/spec"]},
"group#dc0dec4a57ff1ac2d81ca1bd068e337b2254679caf02f21b931f5f7710776c54":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"code_schema","ip":[40,960],"pii":[150,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dc0dec4a57ff1ac2d81ca1bd068e337b2254679caf02f21b931f5f7710776c54","st":[3,1000,3],"unstructured":"yes","targets":["method_result:get_rendering#/methods/get_rendering/returns/$defs/UiSpecRecord/properties/tags"]},
"group#2bd3a5c50d33201e425b58c4b7858e25cf7062750647996059eef65fff8be0cf":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"code_schema","ip":[30,970],"pii":[120,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2bd3a5c50d33201e425b58c4b7858e25cf7062750647996059eef65fff8be0cf","st":[66,970,3],"unstructured":"yes","targets":["method_result:get_rendering#/methods/get_rendering/returns/$defs/UiSpecRecord/properties/tags/items"]},
"group#7602bae52262b89e2839e3cb0968ef1c5b724b75cc373221e78e59b156099317":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"structural_metadata","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"7602bae52262b89e2839e3cb0968ef1c5b724b75cc373221e78e59b156099317","st":[68,950,3],"unstructured":"no","targets":["method_result:get_rendering#/methods/get_rendering/returns/$defs/UiSpecRecord/properties/updated_at"]},
"group#a3e1c4fd1837af21570e74c8f304737967be6a983ae1510d339f6d5a4b8bd943":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"code_schema","ip":[30,970],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a3e1c4fd1837af21570e74c8f304737967be6a983ae1510d339f6d5a4b8bd943","st":[58,1000,2],"unstructured":"no","targets":["method_result:get_rendering#/methods/get_rendering/returns/additionalProperties"]},
"group#72ceca3545178e67c6a38a8e43242cf7cff5ecacb0a6151e0dbf53005464b9be":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"structural_metadata","ip":[20,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"72ceca3545178e67c6a38a8e43242cf7cff5ecacb0a6151e0dbf53005464b9be","st":[57,940,3],"unstructured":"yes","targets":["method_result:get_rendering#/methods/get_rendering/returns/properties/gallery_id"]},
"group#93e0495bc6cf3f9da3e433de85bebdc2eed530b8908336f7663e88cd9e904c85":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"code_schema","ip":[190,810],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"93e0495bc6cf3f9da3e433de85bebdc2eed530b8908336f7663e88cd9e904c85","st":[58,360,3],"unstructured":"yes","targets":["method_result:get_rendering#/methods/get_rendering/returns/properties/rendering"]},
"group#6dcd5c340af285d36f0e133ca3fc5115b67b4ebe7cc87e8abbfadef8a5ba1e2e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"code_schema","ip":[200,810],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6dcd5c340af285d36f0e133ca3fc5115b67b4ebe7cc87e8abbfadef8a5ba1e2e","st":[59,1000,2],"unstructured":"yes","targets":["method_result:get_rendering#/methods/get_rendering/returns/properties/rendering/anyOf/0"]},
"group#3862ca0e205fe7d7bf2938250d9ce3d3bb771ae0202e2254816f506eb7caaef2":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"structural_metadata","ip":[30,970],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3862ca0e205fe7d7bf2938250d9ce3d3bb771ae0202e2254816f506eb7caaef2","st":[40,1000,2],"unstructured":"no","targets":["method_result:get_rendering#/methods/get_rendering/returns/properties/rendering/anyOf/1"]},
"group#7427ddf7077c8bc82494d3bc9e37347760e1d3ef16d3c80ff0c84571fcf73004":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"code_schema","ip":[30,970],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7427ddf7077c8bc82494d3bc9e37347760e1d3ef16d3c80ff0c84571fcf73004","st":[65,1000,2],"unstructured":"yes","targets":["method_input:list_galleries#/methods/list_galleries/args"]},
"group#454b13643e5938e9924b6880dfe7a7e9653651d2a8adc7969c232b60351f3164":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"code_schema","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"454b13643e5938e9924b6880dfe7a7e9653651d2a8adc7969c232b60351f3164","st":[58,1000,2],"unstructured":"no","targets":["method_input:list_galleries#/methods/list_galleries/args/additionalProperties"]},
"group#6528e6934baabf44a5512bc5ab4a19455f1fa62d1b3615ea8db1c8f96779be80":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"code_schema","ip":[90,920],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6528e6934baabf44a5512bc5ab4a19455f1fa62d1b3615ea8db1c8f96779be80","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:list_galleries#/methods/list_galleries/returns"]},
"group#39b69317ec9bd7cfa65742c5e3f578960a1653cde88899a8558539f15560a59d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"code_schema","ip":[120,890],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"39b69317ec9bd7cfa65742c5e3f578960a1653cde88899a8558539f15560a59d","st":[65,840,3],"unstructured":"unresolved","targets":["method_result:list_galleries#/methods/list_galleries/returns/$defs/GalleryDescription"]},
"group#b826400bfa518e0defec1a5d2afe825434f19a5cad59f72a1f90bafddcf4f574":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"code_schema","ip":[40,960],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b826400bfa518e0defec1a5d2afe825434f19a5cad59f72a1f90bafddcf4f574","st":[58,1000,2],"unstructured":"no","targets":["method_result:list_galleries#/methods/list_galleries/returns/$defs/GalleryDescription/additionalProperties"]},
"group#6d397b2cb560de163de684dd454595f93fa52324e5b8ac58e18c6d71f17d84d0":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"code_schema","ip":[30,970],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6d397b2cb560de163de684dd454595f93fa52324e5b8ac58e18c6d71f17d84d0","st":[58,1000,2],"unstructured":"no","targets":["method_result:list_galleries#/methods/list_galleries/returns/additionalProperties"]},
"group#e74f99687229993114209e8bbc4b5e496c6678633aad3e3d36ba8c949b0fe29d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[90,920],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e74f99687229993114209e8bbc4b5e496c6678633aad3e3d36ba8c949b0fe29d","st":[3,1000,3],"unstructured":"unresolved","targets":["method_result:list_galleries#/methods/list_galleries/returns/properties/galleries"]},
"group#c3080a4532ecbfbfc60ac8c02b8ffe40025be7e5894630108d3259782d286513":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"structural_metadata","ip":[50,960],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c3080a4532ecbfbfc60ac8c02b8ffe40025be7e5894630108d3259782d286513","st":[59,1000,2],"unstructured":"unresolved","targets":["method_result:list_galleries#/methods/list_galleries/returns/properties/galleries/items"]},
"group#fc8b792903e17c2cf19852232150b6173ddc9dadcf1251f7753d9403be9f489f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"code_schema","ip":[50,960],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"fc8b792903e17c2cf19852232150b6173ddc9dadcf1251f7753d9403be9f489f","st":[65,1000,2],"unstructured":"no","targets":["method_input:render_schema#/methods/render_schema/args"]},
"group#ac4a5f276b7df65c80a2f0c47e305556948f7ab68cdd9d0d4e3e9fd53d7f07a8":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"code_schema","ip":[30,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ac4a5f276b7df65c80a2f0c47e305556948f7ab68cdd9d0d4e3e9fd53d7f07a8","st":[58,1000,2],"unstructured":"no","targets":["method_input:render_schema#/methods/render_schema/args/additionalProperties"]},
"group#72e5c987347f31cb0faadaf0bed28a8478541de5287ec0d977c45cfca6857a46":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"code_schema","ip":[30,970],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"72e5c987347f31cb0faadaf0bed28a8478541de5287ec0d977c45cfca6857a46","st":[57,860,3],"unstructured":"yes","targets":["method_input:render_schema#/methods/render_schema/args/properties/plugin_id"]},
"group#77defaa0f0aa67bd04315b4f58b6ff1f260ce1db847525256e87029cbde46d12":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"code_schema","ip":[50,960],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"77defaa0f0aa67bd04315b4f58b6ff1f260ce1db847525256e87029cbde46d12","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:render_schema#/methods/render_schema/returns"]},
"group#687bfa0e311a88810ceabc068ceeb18d9464118576ca94f250346f250ac82342":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"code_schema","ip":[20,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"687bfa0e311a88810ceabc068ceeb18d9464118576ca94f250346f250ac82342","st":[58,1000,2],"unstructured":"no","targets":["method_result:render_schema#/methods/render_schema/returns/additionalProperties"]},
"group#fef3973c2b9294cc8f170f605f60fd6bed60cd0d638dc4522755870d6eb97951":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"code_schema","ip":[40,970],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fef3973c2b9294cc8f170f605f60fd6bed60cd0d638dc4522755870d6eb97951","st":[57,830,3],"unstructured":"yes","targets":["method_result:render_schema#/methods/render_schema/returns/properties/canvas_profile_id"]},
"group#814bd7bc34cbf684810432aec4519864d8ad032d863b7430468d1ed2ef1e221d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"code_schema","ip":[10,990],"pii":[10,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"814bd7bc34cbf684810432aec4519864d8ad032d863b7430468d1ed2ef1e221d","st":[8,930,3],"unstructured":"no","targets":["method_result:render_schema#/methods/render_schema/returns/properties/field_count"]},
"group#9c8c8a2326d5355533087c11cd008152194cccb67c1ce6d18a7e7da5c4481cb8":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"code_schema","ip":[10,990],"pii":[10,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"9c8c8a2326d5355533087c11cd008152194cccb67c1ce6d18a7e7da5c4481cb8","st":[8,950,3],"unstructured":"no","targets":["method_result:render_schema#/methods/render_schema/returns/properties/method_count"]},
"group#5c8cd96ac73801a386ecebcad153822b13940854ddeb6fef4d5eae496fd2e01f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"code_schema","ip":[30,980],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5c8cd96ac73801a386ecebcad153822b13940854ddeb6fef4d5eae496fd2e01f","st":[57,890,3],"unstructured":"yes","targets":["method_result:render_schema#/methods/render_schema/returns/properties/plugin_id"]},
"group#03504c633a98059f73c52db767a2210bd3c68749698dda2d8244ac424cbf75d0":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"code_schema","ip":[30,970],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"03504c633a98059f73c52db767a2210bd3c68749698dda2d8244ac424cbf75d0","st":[26,1000,3],"unstructured":"yes","targets":["method_result:render_schema#/methods/render_schema/returns/properties/renderer_schema_hash"]},
"group#97a4e97957b452c032d74eb1526a8d562b70c2c3492995eb66a2ad3194b129c4":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"code_schema","ip":[120,890],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"97a4e97957b452c032d74eb1526a8d562b70c2c3492995eb66a2ad3194b129c4","st":[70,500,3],"unstructured":"yes","targets":["method_result:render_schema#/methods/render_schema/returns/properties/rendering"]},
"group#4be1f305f2997b65eb88356137240938376dc1dc084e5200a230ed2a5802e984":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"code_schema","ip":[30,980],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"4be1f305f2997b65eb88356137240938376dc1dc084e5200a230ed2a5802e984","st":[26,1000,3],"unstructured":"yes","targets":["method_result:render_schema#/methods/render_schema/returns/properties/schema_hash"]},
"group#58d51b4eabdb1231b01c839a8b412ae275f665912605130028dc685262400bb7":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_8a7c1cd4af7964e33b9b6e46_structured-v3_20","chunk_sha256":"fa50ad333dbdf7f7cb1497ceb8e30f7c13bb55fe2318258ca7334b4786a0b600","source_sha256":"5b8f6f9b8117bb42ad8466d11d1695f0be9cc31350c2a3aea770614d96d70d3f","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_mapping_schema.json","version_id":"ver_8a7c1cd4af7964e33b9b6e46"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":860,"context":"code_schema"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"58d51b4eabdb1231b01c839a8b412ae275f665912605130028dc685262400bb7","st":[76,990,3],"unstructured":"yes","targets":["method_result:render_schema#/methods/render_schema/returns/properties/schema_version"]},
"group#62ddffbaa2e1d6429fae457985236d67a11d6de904730265c03e5b32b8a72a10":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"code_schema","ip":[100,910],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"62ddffbaa2e1d6429fae457985236d67a11d6de904730265c03e5b32b8a72a10","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:validate_schema#/methods/validate_schema/args"]},
"group#fa5f048cfd3405d7bb2c77b0c535dba3d80e9a19800e5f02d71d0c79cef8958c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"code_schema","ip":[40,960],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fa5f048cfd3405d7bb2c77b0c535dba3d80e9a19800e5f02d71d0c79cef8958c","st":[58,1000,2],"unstructured":"no","targets":["method_input:validate_schema#/methods/validate_schema/args/additionalProperties"]},
"group#d226f3a2c98e9677d1099d95d0bbb3b86f961b2dd2a3cd4ada31c6beb0576c81":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"code_schema","ip":[40,970],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d226f3a2c98e9677d1099d95d0bbb3b86f961b2dd2a3cd4ada31c6beb0576c81","st":[57,900,3],"unstructured":"yes","targets":["method_input:validate_schema#/methods/validate_schema/args/properties/plugin_id"]},
"group#c2dec096d8d3c83de7e54130f83f2a5701b0f61eccb29e29651292030ffcac74":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"code_schema","ip":[50,960],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c2dec096d8d3c83de7e54130f83f2a5701b0f61eccb29e29651292030ffcac74","st":[65,1000,2],"unstructured":"yes","targets":["method_result:validate_schema#/methods/validate_schema/returns"]},
"group#37cd1b09618d2d18b604b008fee5665d243453f065d52ec0790f5b1b2f2bdf6f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"code_schema","ip":[20,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"37cd1b09618d2d18b604b008fee5665d243453f065d52ec0790f5b1b2f2bdf6f","st":[58,1000,2],"unstructured":"no","targets":["method_result:validate_schema#/methods/validate_schema/returns/additionalProperties"]},
"group#b396813283413cbda539ac370db1a2d6d5bb53511991013e0c26d2ca0a5ce268":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"code_schema","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"b396813283413cbda539ac370db1a2d6d5bb53511991013e0c26d2ca0a5ce268","st":[8,920,3],"unstructured":"no","targets":["method_result:validate_schema#/methods/validate_schema/returns/properties/checked_fields"]},
"group#b6c817b8101f284c732648806900dae3b1ef7b020fb14a283d4a7d9912af01e4":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"code_schema","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"b6c817b8101f284c732648806900dae3b1ef7b020fb14a283d4a7d9912af01e4","st":[8,900,3],"unstructured":"no","targets":["method_result:validate_schema#/methods/validate_schema/returns/properties/checked_methods"]},
"group#ebf24fdef467e3a8477ea8f2f37c3f14b83a0bc19103c1098371e17465dc2e76":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"code_schema","ip":[30,970],"pii":[240,770]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ebf24fdef467e3a8477ea8f2f37c3f14b83a0bc19103c1098371e17465dc2e76","st":[3,840,3],"unstructured":"yes","targets":["method_result:validate_schema#/methods/validate_schema/returns/properties/errors"]},
"group#badbcdec1ddeafb116b94766cb6a7b810d1c8c8e66ac7856ccf321990395c84b":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_c89d692e57afc36884d5554d_structured-v3_7","chunk_sha256":"437994273eed4858fee0638e754e220b40b019ced3799978c7f3fa8ed1f02a53","source_sha256":"1f1e8aa6b39c9078bf4f08360e798479dc1404fdbb4c9f0413795d8aae0bd911","source_uri":"https://raw.githubusercontent.com/usnistgov/OSCAL/2b6c31a9c9f825d1c021689f4941df0d07458239/README_validations.md","version_id":"ver_c89d692e57afc36884d5554d"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":630,"context":"code_schema"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"badbcdec1ddeafb116b94766cb6a7b810d1c8c8e66ac7856ccf321990395c84b","st":[20,900,3],"unstructured":"yes","targets":["method_result:validate_schema#/methods/validate_schema/returns/properties/errors/items"]},
"group#4be50490c7e1dd3c800a60719635fb61a2b0f066fdc7e6d422d5839dfd920b7b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"code_schema","ip":[40,970],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4be50490c7e1dd3c800a60719635fb61a2b0f066fdc7e6d422d5839dfd920b7b","st":[57,860,3],"unstructured":"yes","targets":["method_result:validate_schema#/methods/validate_schema/returns/properties/plugin_id"]},
"group#b7eba62ae41d84ede311abf7f43062741ad4f27e1fbea7478e68c21dd3ce2708":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"code_schema","ip":[30,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"b7eba62ae41d84ede311abf7f43062741ad4f27e1fbea7478e68c21dd3ce2708","st":[26,1000,3],"unstructured":"yes","targets":["method_result:validate_schema#/methods/validate_schema/returns/properties/renderer_schema_hash"]},
"group#dd972d9855e68b1fdac11f5ae46b89f696f832f3f358c2d34333788ee79c1d2a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"code_schema","ip":[20,980],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"dd972d9855e68b1fdac11f5ae46b89f696f832f3f358c2d34333788ee79c1d2a","st":[26,1000,3],"unstructured":"yes","targets":["method_result:validate_schema#/methods/validate_schema/returns/properties/schema_hash"]},
"group#a29a99f18a3b9c55f951e9278af1f723d49c4e3de818cad366ae250715a03039":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_2cce6fbde62d2997efd282ad_structured-v3_8","chunk_sha256":"747467d7788db1e9eb15cc6f754f765c12cbd28f0dc2a032b11e71cbb53a0153","source_sha256":"4f9e277a177adbcca9527612ce450a33dc6096773fa229d413d801d196c61985","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_assessment-results_schema.json","version_id":"ver_2cce6fbde62d2997efd282ad"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":900,"context":"code_schema"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"a29a99f18a3b9c55f951e9278af1f723d49c4e3de818cad366ae250715a03039","st":[76,980,3],"unstructured":"yes","targets":["method_result:validate_schema#/methods/validate_schema/returns/properties/schema_version"]},
"group#d0010dcfcb1b0794b6e935e1fc05ae5365c88ce447bd50531adda9f363968ca5":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"code_schema","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"d0010dcfcb1b0794b6e935e1fc05ae5365c88ce447bd50531adda9f363968ca5","st":[1,1000,3],"unstructured":"no","targets":["method_result:validate_schema#/methods/validate_schema/returns/properties/valid"]}
}"####,
    }
}
// End source-owned Jev field context.
