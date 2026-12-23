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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"structural_metadata","ip":[30,970],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"fc09ccbd4cab1b9fe96a8b02bba79327177a1757fedc74bb177d68143dd31bc2","st":[57,850,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// `workspace` always selects the verified caller's Gemma workspace.
    pub gallery_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"code_schema","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1d482e5b8e8e12124b3f50d9bd806a746b58d54a94078f4236567128576efd62","st":[76,590,3],"unstructured":"no","semantic_type_hint":"unknown"} */ pub document_revision: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"code_schema","ip":[40,960],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"f178e3bfa5f6c2c359854f5e04fba078b89e960c5102f38c68651a837ae050a9","st":[26,1000,3],"unstructured":"yes","semantic_type_hint":"hash_digest"} */ pub renderer_schema_hash: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"structural_metadata","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"0e2b727693aac3234d557f3a8b8b875b2b780dfb8b55927531d4ede88f783b30","st":[8,930,3],"unstructured":"no","semantic_type_hint":"count"} */ pub rendering_count: u64,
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"code_schema","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"209d6aa7c5e6a246dc4dbc72f14c3cb818d046eb5b2fb276a0c6a011a958ff47","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// Stale artifacts can be inspected but cannot be rendered or promoted.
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
"group#fc09ccbd4cab1b9fe96a8b02bba79327177a1757fedc74bb177d68143dd31bc2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"structural_metadata","ip":[30,970],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"fc09ccbd4cab1b9fe96a8b02bba79327177a1757fedc74bb177d68143dd31bc2","st":[57,850,3],"unstructured":"yes","targets":["method_result:list_galleries#/methods/list_galleries/returns/$defs/GalleryDescription/properties/gallery_id"]},
"group#1d482e5b8e8e12124b3f50d9bd806a746b58d54a94078f4236567128576efd62":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"code_schema","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1d482e5b8e8e12124b3f50d9bd806a746b58d54a94078f4236567128576efd62","st":[76,590,3],"unstructured":"no","targets":["method_result:list_galleries#/methods/list_galleries/returns/$defs/GalleryDescription/properties/document_revision"]},
"group#f178e3bfa5f6c2c359854f5e04fba078b89e960c5102f38c68651a837ae050a9":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"code_schema","ip":[40,960],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"f178e3bfa5f6c2c359854f5e04fba078b89e960c5102f38c68651a837ae050a9","st":[26,1000,3],"unstructured":"yes","targets":["method_result:list_galleries#/methods/list_galleries/returns/$defs/GalleryDescription/properties/renderer_schema_hash"]},
"group#0e2b727693aac3234d557f3a8b8b875b2b780dfb8b55927531d4ede88f783b30":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"structural_metadata","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"0e2b727693aac3234d557f3a8b8b875b2b780dfb8b55927531d4ede88f783b30","st":[8,930,3],"unstructured":"no","targets":["method_result:list_galleries#/methods/list_galleries/returns/$defs/GalleryDescription/properties/rendering_count"]},
"group#209d6aa7c5e6a246dc4dbc72f14c3cb818d046eb5b2fb276a0c6a011a958ff47":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"code_schema","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"209d6aa7c5e6a246dc4dbc72f14c3cb818d046eb5b2fb276a0c6a011a958ff47","st":[1,1000,3],"unstructured":"no","targets":["method_result:get_rendering#/methods/get_rendering/returns/properties/render_admitted"]},
"group#c6319a3877ab374eeca1b6d805b412a321538c3c0dc99191a7578cddcc930175":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"code_schema","ip":[130,870],"pii":[120,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c6319a3877ab374eeca1b6d805b412a321538c3c0dc99191a7578cddcc930175","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:get_rendering#/methods/get_rendering/args"]},
"group#13ca745fef3e9c38e5a916e1effeb69c29f7e7d9ca357042f4913ba4f7ac944e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"code_schema","ip":[170,840],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"13ca745fef3e9c38e5a916e1effeb69c29f7e7d9ca357042f4913ba4f7ac944e","st":[58,1000,2],"unstructured":"no","targets":["method_input:get_rendering#/methods/get_rendering/args/additionalProperties"]},
"group#012e26a23f4c7d49150a9542cd8faa16fa216561c27caa993a1f45d55fdf9a95":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"structural_metadata","ip":[50,950],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"012e26a23f4c7d49150a9542cd8faa16fa216561c27caa993a1f45d55fdf9a95","st":[57,950,3],"unstructured":"yes","targets":["method_input:get_rendering#/methods/get_rendering/args/properties/gallery_id"]},
"group#97cb4259ec748c98bf87f99c04feff22f4caee5d054fa082cccef5be7808acd9":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"structural_metadata","ip":[40,970],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"97cb4259ec748c98bf87f99c04feff22f4caee5d054fa082cccef5be7808acd9","st":[57,900,3],"unstructured":"yes","targets":["method_input:get_rendering#/methods/get_rendering/args/properties/rendering_id"]},
"group#24bb1f93cceda7af39cd91bccbc9d58e36bf803ed8ecc67e1ad634b47521d6d9":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"code_schema","ip":[240,770],"pii":[170,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"24bb1f93cceda7af39cd91bccbc9d58e36bf803ed8ecc67e1ad634b47521d6d9","st":[65,1000,2],"unstructured":"yes","targets":["method_result:get_rendering#/methods/get_rendering/returns"]},
"group#e4d54dde3cd57bca59cedb29c3121772a1cc283c29d8ba8e145b9cda9e97834b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"code_schema","ip":[190,810],"pii":[160,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e4d54dde3cd57bca59cedb29c3121772a1cc283c29d8ba8e145b9cda9e97834b","st":[65,870,3],"unstructured":"unresolved","targets":["method_result:get_rendering#/methods/get_rendering/returns/$defs/UiSpecRecord"]},
"group#3b73aaa0df0668f586d741657b02d5e89c820418daa36883ce2a77fe3fa94a7c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"code_schema","ip":[70,940],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3b73aaa0df0668f586d741657b02d5e89c820418daa36883ce2a77fe3fa94a7c","st":[58,1000,2],"unstructured":"no","targets":["method_result:get_rendering#/methods/get_rendering/returns/$defs/UiSpecRecord/additionalProperties"]},
"group#627b7f93f8b4a550ed16f91a141a20b62167f7a6a89cbc03398bf568b6367cc0":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_ffff43f05a7a24624fecd1f3_structured-v3_10","chunk_sha256":"e83fbf5a04497d025345729de41ae6a6068405f459f5ffa786a28f3bd9df8fae","source_sha256":"ce95b3b3ea8de87c020ad4a91075241f6f863a77afe212ee828009830d6042d1","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_component_schema.json","version_id":"ver_ffff43f05a7a24624fecd1f3"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"evidence","source_fingerprint":"627b7f93f8b4a550ed16f91a141a20b62167f7a6a89cbc03398bf568b6367cc0","st":[26,980,3],"unstructured":"yes","targets":["method_result:get_rendering#/methods/get_rendering/returns/$defs/UiSpecRecord/properties/catalog_hash"]},
"group#61c952aefa949bbe23d1aadbc5bc2510f54a4af2a32da1305d994707a10cbd8a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"structural_metadata","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"61c952aefa949bbe23d1aadbc5bc2510f54a4af2a32da1305d994707a10cbd8a","st":[68,930,3],"unstructured":"no","targets":["method_result:get_rendering#/methods/get_rendering/returns/$defs/UiSpecRecord/properties/created_at"]},
"group#ab19dec54f16a90147e84743c7ddc1c21dc16ec89c71feb333f296941e54cba7":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"structural_metadata","ip":[20,980],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"ab19dec54f16a90147e84743c7ddc1c21dc16ec89c71feb333f296941e54cba7","st":[57,740,3],"unstructured":"yes","targets":["method_result:get_rendering#/methods/get_rendering/returns/$defs/UiSpecRecord/properties/id"]},
"group#1b7a094eaf4e5b1d659d9fd003825a03f3abc57ef634cf45615fd8f08d8e8df0":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"structural_metadata","ip":[20,980],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1b7a094eaf4e5b1d659d9fd003825a03f3abc57ef634cf45615fd8f08d8e8df0","st":[76,780,3],"unstructured":"no","targets":["method_result:get_rendering#/methods/get_rendering/returns/$defs/UiSpecRecord/properties/revision"]},
"group#065670c01ccf5ffa3f9475ac005a07e8cdd7e21f0f0424d00d7242be3bc3b91e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"code_schema","ip":[180,830],"pii":[210,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"065670c01ccf5ffa3f9475ac005a07e8cdd7e21f0f0424d00d7242be3bc3b91e","st":[70,520,3],"unstructured":"yes","targets":["method_result:get_rendering#/methods/get_rendering/returns/$defs/UiSpecRecord/properties/spec"]},
"group#b429ddf9a9f509750f2a22bf779118df5eea4866c59f2c6780c6336abc041715":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"code_schema","ip":[40,960],"pii":[150,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b429ddf9a9f509750f2a22bf779118df5eea4866c59f2c6780c6336abc041715","st":[3,1000,3],"unstructured":"yes","targets":["method_result:get_rendering#/methods/get_rendering/returns/$defs/UiSpecRecord/properties/tags"]},
"group#727c3c9aa4b61c784a0e68401356c60dfbd5d56e3aabbf5c38840b3c6a072663":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"code_schema","ip":[30,970],"pii":[120,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"727c3c9aa4b61c784a0e68401356c60dfbd5d56e3aabbf5c38840b3c6a072663","st":[66,970,3],"unstructured":"yes","targets":["method_result:get_rendering#/methods/get_rendering/returns/$defs/UiSpecRecord/properties/tags/items"]},
"group#3269338526edc844649a22b500f52cf2445d0965e6929a602cd2a4d14477a761":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"structural_metadata","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"3269338526edc844649a22b500f52cf2445d0965e6929a602cd2a4d14477a761","st":[68,950,3],"unstructured":"no","targets":["method_result:get_rendering#/methods/get_rendering/returns/$defs/UiSpecRecord/properties/updated_at"]},
"group#d7c450ddbf12dfa1409c117602bc671416209e055bf5620c8388f9e901047dbb":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"code_schema","ip":[30,970],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d7c450ddbf12dfa1409c117602bc671416209e055bf5620c8388f9e901047dbb","st":[58,1000,2],"unstructured":"no","targets":["method_result:get_rendering#/methods/get_rendering/returns/additionalProperties"]},
"group#2c1e3f909f350242bf37024066cc8aa998a6857342fb138aaf3c2241baf217f4":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"structural_metadata","ip":[20,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"2c1e3f909f350242bf37024066cc8aa998a6857342fb138aaf3c2241baf217f4","st":[57,940,3],"unstructured":"yes","targets":["method_result:get_rendering#/methods/get_rendering/returns/properties/gallery_id"]},
"group#b72a4b0a429dfe360597161c97f6ecc9bd9fc2e78a25ac7c471389643b31c291":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"code_schema","ip":[190,810],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b72a4b0a429dfe360597161c97f6ecc9bd9fc2e78a25ac7c471389643b31c291","st":[58,360,3],"unstructured":"yes","targets":["method_result:get_rendering#/methods/get_rendering/returns/properties/rendering"]},
"group#7bad2c4fb781edc185f903a08395343cca5c0d2722c92d1f04f1fe88191bf8d0":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"code_schema","ip":[200,810],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7bad2c4fb781edc185f903a08395343cca5c0d2722c92d1f04f1fe88191bf8d0","st":[59,1000,2],"unstructured":"yes","targets":["method_result:get_rendering#/methods/get_rendering/returns/properties/rendering/anyOf/0"]},
"group#94f400ff3d8390286557b202ae8b5a395cae55582ad91542838d86f6c077a512":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"structural_metadata","ip":[30,970],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"94f400ff3d8390286557b202ae8b5a395cae55582ad91542838d86f6c077a512","st":[40,1000,2],"unstructured":"no","targets":["method_result:get_rendering#/methods/get_rendering/returns/properties/rendering/anyOf/1"]},
"group#3f0d2fd281aa1e0f9d34e9e01db23fc717b60a0c056607b2b3a06f01ef53e845":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"code_schema","ip":[30,970],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3f0d2fd281aa1e0f9d34e9e01db23fc717b60a0c056607b2b3a06f01ef53e845","st":[65,1000,2],"unstructured":"yes","targets":["method_input:list_galleries#/methods/list_galleries/args"]},
"group#f5c47cd67f8ea1c2f96c276adb18b9fcdddde2bea97eef6543cfc9d7601c086a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"code_schema","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f5c47cd67f8ea1c2f96c276adb18b9fcdddde2bea97eef6543cfc9d7601c086a","st":[58,1000,2],"unstructured":"no","targets":["method_input:list_galleries#/methods/list_galleries/args/additionalProperties"]},
"group#87e13415e083b4a403c59cc63cd036debf57f87afea6260994ba413fd9ae6f08":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"code_schema","ip":[90,920],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"87e13415e083b4a403c59cc63cd036debf57f87afea6260994ba413fd9ae6f08","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:list_galleries#/methods/list_galleries/returns"]},
"group#5895dcc2148a558930cbaaa4067c2c7350e316f64cfc50c70e243c6f2fa10a39":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"code_schema","ip":[120,890],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5895dcc2148a558930cbaaa4067c2c7350e316f64cfc50c70e243c6f2fa10a39","st":[65,840,3],"unstructured":"unresolved","targets":["method_result:list_galleries#/methods/list_galleries/returns/$defs/GalleryDescription"]},
"group#86da234b569ffdc3b8f0ce57650da98185fbd180536a7be9862141dd4ec5744e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"code_schema","ip":[40,960],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"86da234b569ffdc3b8f0ce57650da98185fbd180536a7be9862141dd4ec5744e","st":[58,1000,2],"unstructured":"no","targets":["method_result:list_galleries#/methods/list_galleries/returns/$defs/GalleryDescription/additionalProperties"]},
"group#87e127450c55dfb3a7c5559478c4320f0c099885a2adb96e85957d32a4b8e0ba":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"code_schema","ip":[30,970],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"87e127450c55dfb3a7c5559478c4320f0c099885a2adb96e85957d32a4b8e0ba","st":[58,1000,2],"unstructured":"no","targets":["method_result:list_galleries#/methods/list_galleries/returns/additionalProperties"]},
"group#6452dfd7c6b5ce03468da6a8abf17dc75c1e748e332b9f7272ae05202c540e82":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[90,920],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6452dfd7c6b5ce03468da6a8abf17dc75c1e748e332b9f7272ae05202c540e82","st":[3,1000,3],"unstructured":"unresolved","targets":["method_result:list_galleries#/methods/list_galleries/returns/properties/galleries"]},
"group#0a37fa570f09f31f9414eb3ccdcc99e2513340236595a032c6556cb3886365b1":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"structural_metadata","ip":[50,960],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0a37fa570f09f31f9414eb3ccdcc99e2513340236595a032c6556cb3886365b1","st":[59,1000,2],"unstructured":"unresolved","targets":["method_result:list_galleries#/methods/list_galleries/returns/properties/galleries/items"]},
"group#add6be6702a993ebc1c9c8f4202abded25c69d22a3b60d5745b8b1d9bb17f43d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"code_schema","ip":[50,960],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"add6be6702a993ebc1c9c8f4202abded25c69d22a3b60d5745b8b1d9bb17f43d","st":[65,1000,2],"unstructured":"no","targets":["method_input:render_schema#/methods/render_schema/args"]},
"group#8054698b53ffae6db321a0d024704f352c8c542bcd55ed2e378f74148864d67a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"code_schema","ip":[30,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8054698b53ffae6db321a0d024704f352c8c542bcd55ed2e378f74148864d67a","st":[58,1000,2],"unstructured":"no","targets":["method_input:render_schema#/methods/render_schema/args/additionalProperties"]},
"group#f7f5de788b7827c955c2afbc44f6426739080f3f8acf927cb48b7621b62e444c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"code_schema","ip":[30,970],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f7f5de788b7827c955c2afbc44f6426739080f3f8acf927cb48b7621b62e444c","st":[57,860,3],"unstructured":"yes","targets":["method_input:render_schema#/methods/render_schema/args/properties/plugin_id"]},
"group#c4fca0123718ae8491f4f344cd53fbec158501f1a289db4763d100aa5b09002f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"code_schema","ip":[50,960],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c4fca0123718ae8491f4f344cd53fbec158501f1a289db4763d100aa5b09002f","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:render_schema#/methods/render_schema/returns"]},
"group#45a1df221510c16c8f6972c96bb2bcd1ee85611b84edee195c0de6bde65072d7":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"code_schema","ip":[20,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"45a1df221510c16c8f6972c96bb2bcd1ee85611b84edee195c0de6bde65072d7","st":[58,1000,2],"unstructured":"no","targets":["method_result:render_schema#/methods/render_schema/returns/additionalProperties"]},
"group#8b7390fc6bc95d59a0b400d21b36c131ff2de6cac0de2e46b4ef355b9d0b3805":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"code_schema","ip":[40,970],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8b7390fc6bc95d59a0b400d21b36c131ff2de6cac0de2e46b4ef355b9d0b3805","st":[57,830,3],"unstructured":"yes","targets":["method_result:render_schema#/methods/render_schema/returns/properties/canvas_profile_id"]},
"group#5245c8f9f28171797d3f3a5ae8d4e3b56cf6fd875be5fcfbf7c5abc117f752b1":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"code_schema","ip":[10,990],"pii":[10,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"5245c8f9f28171797d3f3a5ae8d4e3b56cf6fd875be5fcfbf7c5abc117f752b1","st":[8,930,3],"unstructured":"no","targets":["method_result:render_schema#/methods/render_schema/returns/properties/field_count"]},
"group#823b12f122f0d2a248fd531f5bb6cc79633b0c513242868d13b8f45335b419a3":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"code_schema","ip":[10,990],"pii":[10,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"823b12f122f0d2a248fd531f5bb6cc79633b0c513242868d13b8f45335b419a3","st":[8,950,3],"unstructured":"no","targets":["method_result:render_schema#/methods/render_schema/returns/properties/method_count"]},
"group#cd2d755eb5e56ca542fa0f5bcb188d1736571fc0586e1d2989976a58c93a2bca":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"code_schema","ip":[30,980],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cd2d755eb5e56ca542fa0f5bcb188d1736571fc0586e1d2989976a58c93a2bca","st":[57,890,3],"unstructured":"yes","targets":["method_result:render_schema#/methods/render_schema/returns/properties/plugin_id"]},
"group#5f87756aed6a71f8640f83bf0259bc0aa3c6664a8a412babf71620159fc99630":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"code_schema","ip":[30,970],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"5f87756aed6a71f8640f83bf0259bc0aa3c6664a8a412babf71620159fc99630","st":[26,1000,3],"unstructured":"yes","targets":["method_result:render_schema#/methods/render_schema/returns/properties/renderer_schema_hash"]},
"group#c46a851673e53a90a63be166f29ecf19c2b501f902d8c56d2ef954392ee7dfee":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"code_schema","ip":[120,890],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c46a851673e53a90a63be166f29ecf19c2b501f902d8c56d2ef954392ee7dfee","st":[70,500,3],"unstructured":"yes","targets":["method_result:render_schema#/methods/render_schema/returns/properties/rendering"]},
"group#957f2e92747822df66f477335470ebe572d3eea19e523210dbf5a7ab36927bab":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"code_schema","ip":[30,980],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"957f2e92747822df66f477335470ebe572d3eea19e523210dbf5a7ab36927bab","st":[26,1000,3],"unstructured":"yes","targets":["method_result:render_schema#/methods/render_schema/returns/properties/schema_hash"]},
"group#aed967ffb5bf7234fcfb01c98bb71650dee41a41a7cea35f6a1ecbabfdc21dc8":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_8a7c1cd4af7964e33b9b6e46_structured-v3_20","chunk_sha256":"fa50ad333dbdf7f7cb1497ceb8e30f7c13bb55fe2318258ca7334b4786a0b600","source_sha256":"5b8f6f9b8117bb42ad8466d11d1695f0be9cc31350c2a3aea770614d96d70d3f","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_mapping_schema.json","version_id":"ver_8a7c1cd4af7964e33b9b6e46"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":860,"context":"code_schema"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"aed967ffb5bf7234fcfb01c98bb71650dee41a41a7cea35f6a1ecbabfdc21dc8","st":[76,990,3],"unstructured":"yes","targets":["method_result:render_schema#/methods/render_schema/returns/properties/schema_version"]},
"group#dce2c5e54da245e8a0f9cd94eb50d9e1f90de7b67ef3520729ca06b41ad09487":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"code_schema","ip":[100,910],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"dce2c5e54da245e8a0f9cd94eb50d9e1f90de7b67ef3520729ca06b41ad09487","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:validate_schema#/methods/validate_schema/args"]},
"group#9af3469614fce5c50eb42637e021312fea1030db68c19eb66a798255b986e719":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"code_schema","ip":[40,960],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9af3469614fce5c50eb42637e021312fea1030db68c19eb66a798255b986e719","st":[58,1000,2],"unstructured":"no","targets":["method_input:validate_schema#/methods/validate_schema/args/additionalProperties"]},
"group#1eb26bf69931e8144aecb3b9e8b0f475b5aca0d047363ea7264613244afaf838":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"code_schema","ip":[40,970],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1eb26bf69931e8144aecb3b9e8b0f475b5aca0d047363ea7264613244afaf838","st":[57,900,3],"unstructured":"yes","targets":["method_input:validate_schema#/methods/validate_schema/args/properties/plugin_id"]},
"group#e3214a79b954885613c50f3877d258a0c4f0d738cc5065025969dec12c8bc979":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"code_schema","ip":[50,960],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e3214a79b954885613c50f3877d258a0c4f0d738cc5065025969dec12c8bc979","st":[65,1000,2],"unstructured":"yes","targets":["method_result:validate_schema#/methods/validate_schema/returns"]},
"group#5f6f42f8b6efeb4af155fce1067876c2b07bf382fa70d80462f06b03f2cf9b96":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"code_schema","ip":[20,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5f6f42f8b6efeb4af155fce1067876c2b07bf382fa70d80462f06b03f2cf9b96","st":[58,1000,2],"unstructured":"no","targets":["method_result:validate_schema#/methods/validate_schema/returns/additionalProperties"]},
"group#be00a54fec65e31f6a713400412394273d181b2f8e71403593a7e4d99c5f406a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"code_schema","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"be00a54fec65e31f6a713400412394273d181b2f8e71403593a7e4d99c5f406a","st":[8,920,3],"unstructured":"no","targets":["method_result:validate_schema#/methods/validate_schema/returns/properties/checked_fields"]},
"group#d2e6274979a2ea1fa8f2399697c0f0dbf30f91b84c55dd61157e6d447640a1ad":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"code_schema","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"d2e6274979a2ea1fa8f2399697c0f0dbf30f91b84c55dd61157e6d447640a1ad","st":[8,900,3],"unstructured":"no","targets":["method_result:validate_schema#/methods/validate_schema/returns/properties/checked_methods"]},
"group#c7f216f319e1ec41509e2c04d64a4175f0e96a00b3f7cc90cce11bf1d9992ba7":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"code_schema","ip":[30,970],"pii":[240,770]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c7f216f319e1ec41509e2c04d64a4175f0e96a00b3f7cc90cce11bf1d9992ba7","st":[3,840,3],"unstructured":"yes","targets":["method_result:validate_schema#/methods/validate_schema/returns/properties/errors"]},
"group#12b4a2becfb6ea74c2a874b23374986eec3cda3b9e669e5558e25ee27f29b433":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_c89d692e57afc36884d5554d_structured-v3_7","chunk_sha256":"437994273eed4858fee0638e754e220b40b019ced3799978c7f3fa8ed1f02a53","source_sha256":"1f1e8aa6b39c9078bf4f08360e798479dc1404fdbb4c9f0413795d8aae0bd911","source_uri":"https://raw.githubusercontent.com/usnistgov/OSCAL/2b6c31a9c9f825d1c021689f4941df0d07458239/README_validations.md","version_id":"ver_c89d692e57afc36884d5554d"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":630,"context":"code_schema"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"12b4a2becfb6ea74c2a874b23374986eec3cda3b9e669e5558e25ee27f29b433","st":[20,900,3],"unstructured":"yes","targets":["method_result:validate_schema#/methods/validate_schema/returns/properties/errors/items"]},
"group#3829168c235bf68d16229ad4ba2378e09798ef52a15f9de2789bf2f28d3b6df6":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"code_schema","ip":[40,970],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3829168c235bf68d16229ad4ba2378e09798ef52a15f9de2789bf2f28d3b6df6","st":[57,860,3],"unstructured":"yes","targets":["method_result:validate_schema#/methods/validate_schema/returns/properties/plugin_id"]},
"group#27db0595d70c7709e0369d2b81ab18f6d7b7322f05fe91361dc6d1c8bced8d48":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"code_schema","ip":[30,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"27db0595d70c7709e0369d2b81ab18f6d7b7322f05fe91361dc6d1c8bced8d48","st":[26,1000,3],"unstructured":"yes","targets":["method_result:validate_schema#/methods/validate_schema/returns/properties/renderer_schema_hash"]},
"group#71314fb31e7600c5e8c954e38cbc38b41f3b4b3bee772d2ddf47872d6f06979d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"code_schema","ip":[20,980],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"71314fb31e7600c5e8c954e38cbc38b41f3b4b3bee772d2ddf47872d6f06979d","st":[26,1000,3],"unstructured":"yes","targets":["method_result:validate_schema#/methods/validate_schema/returns/properties/schema_hash"]},
"group#d7d0d27b71dea7a21bc4b0eace90fcb7a1a15f2b805ff5bc8be73f96c39383ec":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_2cce6fbde62d2997efd282ad_structured-v3_8","chunk_sha256":"747467d7788db1e9eb15cc6f754f765c12cbd28f0dc2a032b11e71cbb53a0153","source_sha256":"4f9e277a177adbcca9527612ce450a33dc6096773fa229d413d801d196c61985","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_assessment-results_schema.json","version_id":"ver_2cce6fbde62d2997efd282ad"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":900,"context":"code_schema"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"d7d0d27b71dea7a21bc4b0eace90fcb7a1a15f2b805ff5bc8be73f96c39383ec","st":[76,980,3],"unstructured":"yes","targets":["method_result:validate_schema#/methods/validate_schema/returns/properties/schema_version"]},
"group#9951d3dd831017104834e5abe495a612703b0e80b0ad1f19fda7773695641e30":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"code_schema","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"9951d3dd831017104834e5abe495a612703b0e80b0ad1f19fda7773695641e30","st":[1,1000,3],"unstructured":"no","targets":["method_result:validate_schema#/methods/validate_schema/returns/properties/valid"]}
}"####,
    }
}
// End source-owned Jev field context.
