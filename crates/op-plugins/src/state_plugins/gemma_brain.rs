//! Gemma brain — the umbrella cognitive plugin.
//!
//! Gemma does multiple things, so this is a "brain", not a "router": it owns the
//! tag-routing / subid-classification configuration, the four reasoning
//! perspectives, and the UI-spec gallery surface. It is the WHAT-to-decide
//! surface; its retained taxonomy and private UI workspace methods are local,
//! not inference wrappers. Model selection and inference belong to
//! [`super::threetched`]; "gemma" is a brain brand, not a model binding.
//!
//! The MutationEngine owns the canonical private workspace methods and commits
//! their full state to owner-scoped SHM before streaming wakeups. The retained
//! legacy generator is not the authority for this plugin's existence or state.

#[path = "gemma_brain_methods.rs"]
pub mod methods;
#[path = "ui_workspace_methods.rs"]
pub mod workspace;

use anyhow::Result;
use async_trait::async_trait;
use op_state::{ApplyResult, Checkpoint, PluginCapabilities, StateDiff, StatePlugin};
use op_state_store::PluginSchema;
use serde::{Deserialize, Serialize};
use simd_json::OwnedValue as Value;

/// Tag-routing / subid-classification configuration owned by the brain.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.software.gemma-brain.routing.schema@v1"))]
pub struct GemmaRouting {
    /// Whether Gemma performs OSCAL subid classification.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.service.gemma-brain.subid-classification@v1"))]
    pub subid_classification: bool,
    /// Whether Gemma performs xray/OpenFlow tag routing.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.service.gemma-brain.tag-routing@v1"))]
    pub tag_routing: bool,
    /// xray config the routing decisions are written into.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "src.service.gemma-brain.xray-config@v1"))]
    pub xray_config_path: String,
}

/// UI-spec gallery surface (the artifact the lovable SPA renders).
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.software.gemma-brain.gallery.schema@v1"))]
pub struct GemmaGallery {
    /// Tmpfs path of the gallery JSON (formerly produced by the retired `op-gemma` binary).
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "exp.service.gemma-brain.gallery-path@v1"))]
    pub specs_path: String,
    /// Target number of specs the gallery is topped up to.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.service.gemma-brain.target-count@v1"))]
    pub target_count: u32,
    /// Current number of specs present (observed live).
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.gemma-brain.spec-count@v1"))]
    pub spec_count: u32,
}

/// Top-level state for the Gemma brain.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.software.plugin.gemma-brain.schema@v1"))]
#[schemars(extend("x-oscal-category" = "llm"))]
pub struct GemmaBrainState {
    /// Committed private workspace revision; not public_state-authorized.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(extend("x-oscal-subid" = "obs.service.gemma.ui-workspace.revision@v2"))]
    pub document_revision: Option<u64>,
    /// Stored json_render schema hash, not a recomputed/global catalog hash.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(extend("x-oscal-subid" = "src.service.gemma.ui-renderer.schema-hash@v2"))]
    pub catalog_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(extend("x-oscal-subid" = "obs.service.gemma.ui-workspace.jobs@v2"))]
    pub jobs: Option<std::collections::BTreeMap<String, workspace::UiGenerationJob>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(extend("x-oscal-subid" = "obs.service.gemma.ui-workspace.specs@v2"))]
    pub specs: Option<std::collections::BTreeMap<String, workspace::UiSpecRecord>>,
    /// Derived operational status (observed): `unavailable` (no gallery
    /// producer present), `empty`, `partial`, or `ready`.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "obs.software.gemma-brain.status@v1"))]
    pub status: String,
    /// The generic LLM plugin this brain consumes for inference. Not a model —
    /// the model is selected inside that plugin.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.service.gemma-brain.llm-plugin@v1"))]
    pub llm_plugin: String,
    /// Enabled reasoning perspectives (the four axes).
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.service.gemma-brain.perspectives@v1"))]
    pub perspectives: Vec<String>,
    /// Registered model-agnostic routing tags in this private workspace.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tags: Option<std::collections::BTreeMap<String, methods::GemmaTag>>,
    /// Monotonic revision of the private tag taxonomy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub taxonomy_revision: Option<u64>,
    /// Requester/session-private proposals awaiting a human decision. Kept
    /// apart from the editable workspace projection and every general stream;
    /// read only through the dedicated confirmation selection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(extend("x-oscal-subid" = "obs.service.gemma.ui-proposals@v1"))]
    pub ui_proposals: Option<std::collections::BTreeMap<String, workspace::UiProposal>>,
    /// Routing / subid-classification configuration.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "mut.service.gemma-brain.routing@v1"))]
    pub routing: GemmaRouting,
    /// UI-spec gallery surface.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "sch.software.gemma-brain.gallery@v1"))]
    pub gallery: GemmaGallery,
}

pub struct GemmaBrainPlugin;

impl Default for GemmaBrainPlugin {
    fn default() -> Self {
        Self
    }
}

impl GemmaBrainPlugin {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl StatePlugin for GemmaBrainPlugin {
    fn name(&self) -> &str {
        "gemma_brain"
    }

    fn version(&self) -> &str {
        "4.2.0"
    }

    fn schema(&self) -> Option<PluginSchema> {
        let mut schema = gemma_brain_schema();
        super::common::oscal::ensure_category_metadata_fields(&mut schema);
        Some(schema.subsidiary(|capability| matches!(capability, "gemma.invoke" | "gemma.read")))
    }

    async fn calculate_diff(&self, _current: &Value, _desired: &Value) -> Result<StateDiff> {
        anyhow::bail!("Gemma reconciliation requires canonical owner-scoped method dispatch")
    }

    async fn apply_state(&self, _diff: &StateDiff) -> Result<ApplyResult> {
        anyhow::bail!("Gemma mutation requires canonical owner-scoped method dispatch")
    }

    async fn verify_state(&self, _desired: &Value) -> Result<bool> {
        anyhow::bail!("Gemma verification requires a committed owner-scoped projection")
    }

    async fn create_checkpoint(&self) -> Result<Checkpoint> {
        anyhow::bail!("Gemma has no generic checkpoint owner")
    }

    async fn rollback(&self, _checkpoint: &Checkpoint) -> Result<()> {
        anyhow::bail!("Gemma has no generic rollback owner")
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

/// Canonical `gemma_brain` schema derived from [`GemmaBrainState`] via schemars.
pub(crate) fn gemma_brain_schema() -> PluginSchema {
    let root = serde_json::to_value(schemars::schema_for!(GemmaBrainState))
        .expect("schemars schema serializes to JSON");
    let mut schema = super::schemars_adapter::plugin_schema_from_json(
        "gemma_brain",
        "4.2.0",
        "Gemma cognitive brain: local tag taxonomy, subid classification, reasoning perspectives, and private JSON-render UI workspace",
        &root,
    );

    // Add methods
    use super::plugin_scaffold_helpers::method_decl_from_schemars_with_output;
    use op_state_store::SideEffect;

    schema.methods.insert(
        "classify".to_string(),
        method_decl_from_schemars_with_output::<methods::ClassifyInput, methods::ClassifyOutput>(
            "classify",
            SideEffect::Read,
            true,
            "gemma.invoke",
            "mut.service.gemma.classify@v1",
        ),
    );
    schema.methods.insert(
        "list_perspectives".to_string(),
        method_decl_from_schemars_with_output::<
            methods::ListTaxonomyInput,
            methods::ListPerspectivesOutput,
        >(
            "list_perspectives",
            SideEffect::Read,
            true,
            "gemma.read",
            "obs.service.gemma.perspective.list@v1",
        ),
    );
    schema.methods.insert(
        "list_tags".to_string(),
        method_decl_from_schemars_with_output::<methods::ListTaxonomyInput, methods::ListTagsOutput>(
            "list_tags",
            SideEffect::Read,
            true,
            "gemma.read",
            "obs.service.gemma.tag.list@v1",
        ),
    );
    schema.methods.insert(
        "register_tag".to_string(),
        method_decl_from_schemars_with_output::<
            methods::RegisterTagInput,
            methods::RegisterTagOutput,
        >(
            "register_tag",
            SideEffect::Mutation,
            false,
            "gemma.invoke",
            "mut.service.gemma.tag.register@v1",
        ),
    );
    schema.methods.insert(
        "analyze_intent".to_string(),
        method_decl_from_schemars_with_output::<
            methods::AnalyzeIntentInput,
            methods::AnalyzeIntentOutput,
        >(
            "analyze_intent",
            SideEffect::Read,
            true,
            "gemma.invoke",
            "mut.service.gemma.intent.analyze@v1",
        ),
    );

    workspace::declare_methods(&mut schema);
    schema.dependencies = vec!["json_render".into()];

    schema.capabilities.insert(
        "gemma.invoke".to_string(),
        op_state_store::CapabilityDecl {
            id: "gemma.invoke".to_string(),
            description: "Grants: classify, register_tag, analyze_intent and canonical private UI workspace mutations/recovery.".to_string(),
        },
    );
    schema.capabilities.insert(
        workspace::UI_PROPOSAL_DECIDE_CAPABILITY.to_string(),
        op_state_store::CapabilityDecl {
            id: workspace::UI_PROPOSAL_DECIDE_CAPABILITY.to_string(),
            description: "Reads only the caller's own pending proposals through the dedicated confirmation selection and decides them. Never grants the proposed action.".to_string(),
        },
    );
    schema.capabilities.insert(
        "gemma.read".to_string(),
        op_state_store::CapabilityDecl {
            id: "gemma.read".to_string(),
            description: "Grants: list_perspectives, list_tags and canonical private UI workspace/spec/job reads.".to_string(),
        },
    );

    schema
}

// Self-registration: the plugin registry discovers this via inventory
// (single source of the catalog; no central dispatch list).
inventory::submit! {
    crate::default_registry::PluginReg::new("gemma_brain", |_ctx| std::sync::Arc::new(GemmaBrainPlugin::new()))
}

// Source-owned Jev field context. Candidate classifications require review.
inventory::submit! {
    op_blob::field_context::PluginFieldContexts {
        plugin_id: "gemma_brain",
        contract_sha256: "e94ec6d07c6898099334105d294ad25470211d29895ff3a49c58fa57a0cde566",
        annotations_json: r####"{"version":2,"runs":[{"model":"jev-1.16.0","questions_sha256":"ccbfe5b0f3852cf895b03e49d8f616019e7b471535a6ecde2ba77def254c27a3","date":"2026-12-28"}],"categories":["quantities","text_markup_structured_content","enumerations_sets_choice","identifiers_references","workflow_distributed_systems_orchestration","ai_search_analytics","temporal_date_time","coding_vcs_software_architecture","devops_cloud_sre","observability_audit_governance","networking_infrastructure_systems","compliance_privacy_grc"],"types":["limit","display_text","tag_list","enum","uuid","version","record_ref","element_id","cursor","digest","explanation","score","timestamp","count","actor_ref","capability_ref","file_path","plugin_ref","uri","method_ref","resource_path","hostname","idempotency_key"],"restricted_reasons":["personal","network"],"labels":[
{"run":0,"secret":["unresolved",40,"contents"],"personal":["unresolved",100,"contents"],"restricted":"unresolved","targets":["method_input:analyze_intent#/methods/analyze_intent/args"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_input:analyze_intent#/methods/analyze_intent/args/additionalProperties"]},
{"run":0,"category":0,"type":[0,920],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:analyze_intent#/methods/analyze_intent/args/properties/limit"]},
{"run":0,"category":1,"secret":["no",30,"model"],"personal":["no",100,"model"],"restricted":"unresolved","targets":["method_input:analyze_intent#/methods/analyze_intent/args/properties/text"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",80,"contents"],"restricted":"no","targets":["method_input:classify#/methods/classify/args"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_input:classify#/methods/classify/args/additionalProperties"]},
{"run":0,"category":0,"type":[0,950],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:classify#/methods/classify/args/properties/limit"]},
{"run":0,"category":1,"type":[1,700],"secret":["no",30,"model"],"personal":["no",110,"model"],"restricted":"no","targets":["method_input:classify#/methods/classify/args/properties/text"]},
{"run":0,"secret":["unresolved",30,"contents"],"personal":["unresolved",70,"contents"],"restricted":"unresolved","targets":["method_input:create_ui_spec#/methods/create_ui_spec/args"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_input:create_ui_spec#/methods/create_ui_spec/args/additionalProperties"]},
{"run":0,"secret":["no",30,"model"],"personal":["no",30,"model"],"restricted":"unresolved","targets":["method_input:create_ui_spec#/methods/create_ui_spec/args/properties/spec"]},
{"run":0,"category":2,"type":[2,1000],"secret":["no",10,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_input:create_ui_spec#/methods/create_ui_spec/args/properties/tags"]},
{"run":0,"category":2,"type":[2,790],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:create_ui_spec#/methods/create_ui_spec/args/properties/tags/items"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:decide_ui_proposal#/methods/decide_ui_proposal/args"]},
{"run":0,"category":2,"type":[3,820],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:decide_ui_proposal#/methods/decide_ui_proposal/args/$defs/UiProposalDecision"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_input:decide_ui_proposal#/methods/decide_ui_proposal/args/additionalProperties"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:decide_ui_proposal#/methods/decide_ui_proposal/args/properties/decision"]},
{"run":0,"category":3,"type":[4,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:decide_ui_proposal#/methods/decide_ui_proposal/args/properties/proposal_id"]},
{"run":0,"category":3,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:decide_ui_proposal#/methods/decide_ui_proposal/args/properties/revision"]},
{"run":0,"secret":["no",40,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_input:delete_ui_job#/methods/delete_ui_job/args"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_input:delete_ui_job#/methods/delete_ui_job/args/additionalProperties"]},
{"run":0,"category":3,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:delete_ui_job#/methods/delete_ui_job/args/properties/expected_revision"]},
{"run":0,"category":3,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:delete_ui_job#/methods/delete_ui_job/args/properties/job_id"]},
{"run":0,"secret":["no",40,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_input:delete_ui_spec#/methods/delete_ui_spec/args"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_input:delete_ui_spec#/methods/delete_ui_spec/args/additionalProperties"]},
{"run":0,"category":3,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:delete_ui_spec#/methods/delete_ui_spec/args/properties/expected_revision"]},
{"run":0,"category":3,"type":[6,720],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:delete_ui_spec#/methods/delete_ui_spec/args/properties/spec_id"]},
{"run":0,"secret":["no",50,"contents"],"personal":["no",60,"contents"],"restricted":"no","targets":["method_input:get_ui_job#/methods/get_ui_job/args"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_input:get_ui_job#/methods/get_ui_job/args/additionalProperties"]},
{"run":0,"category":4,"secret":["no",30,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:get_ui_job#/methods/get_ui_job/args/properties/job_id"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",60,"contents"],"restricted":"no","targets":["method_input:get_ui_spec#/methods/get_ui_spec/args"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_input:get_ui_spec#/methods/get_ui_spec/args/additionalProperties"]},
{"run":0,"category":3,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:get_ui_spec#/methods/get_ui_spec/args/properties/spec_id"]},
{"run":0,"secret":["no",60,"contents"],"personal":["no",110,"contents"],"restricted":"no","targets":["method_input:get_ui_workspace#/methods/get_ui_workspace/args"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_input:get_ui_workspace#/methods/get_ui_workspace/args/additionalProperties"]},
{"run":0,"secret":["no",70,"contents"],"personal":["no",110,"contents"],"restricted":"no","targets":["method_input:handle_ui_event#/methods/handle_ui_event/args"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_input:handle_ui_event#/methods/handle_ui_event/args/additionalProperties"]},
{"run":0,"category":3,"type":[7,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:handle_ui_event#/methods/handle_ui_event/args/properties/element_id"]},
{"run":0,"category":2,"type":[3,740],"secret":["no",20,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:handle_ui_event#/methods/handle_ui_event/args/properties/event"]},
{"run":0,"category":3,"type":[5,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:handle_ui_event#/methods/handle_ui_event/args/properties/expected_revision"]},
{"run":0,"category":3,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:handle_ui_event#/methods/handle_ui_event/args/properties/spec_id"]},
{"run":0,"secret":["no",40,"contents"],"personal":["no",80,"contents"],"restricted":"no","targets":["method_input:list_perspectives#/methods/list_perspectives/args"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_input:list_perspectives#/methods/list_perspectives/args/additionalProperties"]},
{"run":0,"secret":["no",40,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_input:list_tags#/methods/list_tags/args"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_input:list_tags#/methods/list_tags/args/additionalProperties"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_input:list_ui_specs#/methods/list_ui_specs/args"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_input:list_ui_specs#/methods/list_ui_specs/args/additionalProperties"]},
{"run":0,"category":3,"type":[8,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:list_ui_specs#/methods/list_ui_specs/args/properties/after"]},
{"run":0,"category":0,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:list_ui_specs#/methods/list_ui_specs/args/properties/limit"]},
{"run":0,"secret":["no",70,"contents"],"personal":["no",50,"contents"],"restricted":"no","targets":["method_input:rebind_ui_renderer#/methods/rebind_ui_renderer/args"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_input:rebind_ui_renderer#/methods/rebind_ui_renderer/args/additionalProperties"]},
{"run":0,"category":3,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:rebind_ui_renderer#/methods/rebind_ui_renderer/args/properties/expected_document_revision"]},
{"run":0,"category":3,"type":[9,960],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:rebind_ui_renderer#/methods/rebind_ui_renderer/args/properties/expected_previous_catalog_hash"]},
{"run":0,"secret":["no",150,"contents"],"personal":["no",100,"contents"],"restricted":"no","targets":["method_input:recover_ui_workspace#/methods/recover_ui_workspace/args"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_input:recover_ui_workspace#/methods/recover_ui_workspace/args/additionalProperties"]},
{"run":0,"secret":["no",80,"contents"],"personal":["no",70,"contents"],"restricted":"no","targets":["method_input:register_tag#/methods/register_tag/args"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_input:register_tag#/methods/register_tag/args/$defs/GemmaTag","method_result:get_ui_workspace#/methods/get_ui_workspace/returns/$defs/GemmaTag","method_result:list_tags#/methods/list_tags/returns/$defs/GemmaTag","method_result:recover_ui_workspace#/methods/recover_ui_workspace/returns/$defs/GemmaTag","method_result:register_tag#/methods/register_tag/returns/$defs/GemmaTag"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_input:register_tag#/methods/register_tag/args/$defs/GemmaTag/additionalProperties","method_result:get_ui_workspace#/methods/get_ui_workspace/returns/$defs/GemmaTag/additionalProperties","method_result:list_tags#/methods/list_tags/returns/$defs/GemmaTag/additionalProperties","method_result:recover_ui_workspace#/methods/recover_ui_workspace/returns/$defs/GemmaTag/additionalProperties","method_result:register_tag#/methods/register_tag/returns/$defs/GemmaTag/additionalProperties"]},
{"run":0,"category":1,"type":[10,990],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:register_tag#/methods/register_tag/args/$defs/GemmaTag/properties/description","method_result:get_ui_workspace#/methods/get_ui_workspace/returns/$defs/GemmaTag/properties/description","method_result:list_tags#/methods/list_tags/returns/$defs/GemmaTag/properties/description","method_result:recover_ui_workspace#/methods/recover_ui_workspace/returns/$defs/GemmaTag/properties/description","method_result:register_tag#/methods/register_tag/returns/$defs/GemmaTag/properties/description"]},
{"run":0,"category":3,"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:register_tag#/methods/register_tag/args/$defs/GemmaTag/properties/id","method_result:get_ui_workspace#/methods/get_ui_workspace/returns/$defs/GemmaTag/properties/id","method_result:list_tags#/methods/list_tags/returns/$defs/GemmaTag/properties/id","method_result:recover_ui_workspace#/methods/recover_ui_workspace/returns/$defs/GemmaTag/properties/id","method_result:register_tag#/methods/register_tag/returns/$defs/GemmaTag/properties/id"]},
{"run":0,"category":2,"type":[2,1000],"secret":["no",0,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_input:register_tag#/methods/register_tag/args/$defs/GemmaTag/properties/keywords","method_result:get_ui_workspace#/methods/get_ui_workspace/returns/$defs/GemmaTag/properties/keywords","method_result:list_tags#/methods/list_tags/returns/$defs/GemmaTag/properties/keywords","method_result:recover_ui_workspace#/methods/recover_ui_workspace/returns/$defs/GemmaTag/properties/keywords","method_result:register_tag#/methods/register_tag/returns/$defs/GemmaTag/properties/keywords"]},
{"run":0,"category":2,"type":[2,940],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:register_tag#/methods/register_tag/args/$defs/GemmaTag/properties/keywords/items","method_result:get_ui_workspace#/methods/get_ui_workspace/returns/$defs/GemmaTag/properties/keywords/items","method_result:list_tags#/methods/list_tags/returns/$defs/GemmaTag/properties/keywords/items","method_result:recover_ui_workspace#/methods/recover_ui_workspace/returns/$defs/GemmaTag/properties/keywords/items","method_result:register_tag#/methods/register_tag/returns/$defs/GemmaTag/properties/keywords/items"]},
{"run":0,"category":1,"type":[1,920],"secret":["no",0,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_input:register_tag#/methods/register_tag/args/$defs/GemmaTag/properties/label","method_result:get_ui_workspace#/methods/get_ui_workspace/returns/$defs/GemmaTag/properties/label","method_result:list_tags#/methods/list_tags/returns/$defs/GemmaTag/properties/label","method_result:recover_ui_workspace#/methods/recover_ui_workspace/returns/$defs/GemmaTag/properties/label","method_result:register_tag#/methods/register_tag/returns/$defs/GemmaTag/properties/label"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_input:register_tag#/methods/register_tag/args/$defs/GemmaTag/properties/perspectives","method_result:get_ui_workspace#/methods/get_ui_workspace/returns/$defs/GemmaTag/properties/perspectives","method_result:list_tags#/methods/list_tags/returns/$defs/GemmaTag/properties/perspectives","method_result:recover_ui_workspace#/methods/recover_ui_workspace/returns/$defs/GemmaTag/properties/perspectives","method_result:register_tag#/methods/register_tag/returns/$defs/GemmaTag/properties/perspectives"]},
{"run":0,"category":1,"secret":["no",10,"model"],"personal":["no",60,"model"],"restricted":"no","targets":["method_input:register_tag#/methods/register_tag/args/$defs/GemmaTag/properties/perspectives/items","method_result:get_ui_workspace#/methods/get_ui_workspace/returns/$defs/GemmaTag/properties/perspectives/items","method_result:list_tags#/methods/list_tags/returns/$defs/GemmaTag/properties/perspectives/items","method_result:recover_ui_workspace#/methods/recover_ui_workspace/returns/$defs/GemmaTag/properties/perspectives/items","method_result:register_tag#/methods/register_tag/returns/$defs/GemmaTag/properties/perspectives/items"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_input:register_tag#/methods/register_tag/args/additionalProperties"]},
{"run":0,"category":3,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:register_tag#/methods/register_tag/args/properties/expected_taxonomy_revision"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_input:register_tag#/methods/register_tag/args/properties/tag"]},
{"run":0,"secret":["unresolved",30,"contents"],"personal":["unresolved",60,"contents"],"restricted":"unresolved","targets":["method_input:update_ui_spec#/methods/update_ui_spec/args"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_input:update_ui_spec#/methods/update_ui_spec/args/additionalProperties"]},
{"run":0,"category":3,"type":[7,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:update_ui_spec#/methods/update_ui_spec/args/properties/element_id"]},
{"run":0,"category":3,"type":[5,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:update_ui_spec#/methods/update_ui_spec/args/properties/expected_revision"]},
{"run":0,"secret":["no",20,"model"],"personal":["no",20,"model"],"restricted":"unresolved","targets":["method_input:update_ui_spec#/methods/update_ui_spec/args/properties/properties"]},
{"run":0,"category":3,"type":[6,770],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:update_ui_spec#/methods/update_ui_spec/args/properties/spec_id"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",70,"contents"],"restricted":"no","targets":["method_result:analyze_intent#/methods/analyze_intent/returns"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_result:analyze_intent#/methods/analyze_intent/returns/$defs/TagMatch","method_result:classify#/methods/classify/returns/$defs/TagMatch"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_result:analyze_intent#/methods/analyze_intent/returns/$defs/TagMatch/additionalProperties","method_result:classify#/methods/classify/returns/$defs/TagMatch/additionalProperties"]},
{"run":0,"category":2,"type":[2,950],"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:analyze_intent#/methods/analyze_intent/returns/$defs/TagMatch/properties/matched_keywords","method_result:classify#/methods/classify/returns/$defs/TagMatch/properties/matched_keywords"]},
{"run":0,"category":2,"secret":["no",0,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:analyze_intent#/methods/analyze_intent/returns/$defs/TagMatch/properties/matched_keywords/items","method_result:classify#/methods/classify/returns/$defs/TagMatch/properties/matched_keywords/items"]},
{"run":0,"category":5,"type":[11,890],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:analyze_intent#/methods/analyze_intent/returns/$defs/TagMatch/properties/score","method_result:classify#/methods/classify/returns/$defs/TagMatch/properties/score"]},
{"run":0,"category":3,"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:analyze_intent#/methods/analyze_intent/returns/$defs/TagMatch/properties/tag_id","method_result:classify#/methods/classify/returns/$defs/TagMatch/properties/tag_id"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_result:analyze_intent#/methods/analyze_intent/returns/additionalProperties"]},
{"run":0,"category":1,"secret":["no",0,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_result:analyze_intent#/methods/analyze_intent/returns/properties/intent"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_result:analyze_intent#/methods/analyze_intent/returns/properties/matches"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:analyze_intent#/methods/analyze_intent/returns/properties/matches/items"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_result:analyze_intent#/methods/analyze_intent/returns/properties/perspectives"]},
{"run":0,"category":1,"secret":["no",10,"model"],"personal":["no",60,"model"],"restricted":"no","targets":["method_result:analyze_intent#/methods/analyze_intent/returns/properties/perspectives/items"]},
{"run":0,"category":3,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:analyze_intent#/methods/analyze_intent/returns/properties/taxonomy_revision"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",70,"contents"],"restricted":"no","targets":["method_result:classify#/methods/classify/returns"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:classify#/methods/classify/returns/additionalProperties"]},
{"run":0,"category":5,"secret":["no",0,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_result:classify#/methods/classify/returns/properties/classification"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_result:classify#/methods/classify/returns/properties/matches"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_result:classify#/methods/classify/returns/properties/matches/items"]},
{"run":0,"category":3,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:classify#/methods/classify/returns/properties/taxonomy_revision"]},
{"run":0,"secret":["unresolved",40,"contents"],"personal":["unresolved",40,"contents"],"restricted":"unresolved","targets":["method_result:create_ui_spec#/methods/create_ui_spec/returns"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",20,"contents"],"restricted":"unresolved","targets":["method_result:create_ui_spec#/methods/create_ui_spec/returns/$defs/UiSpecRecord","method_result:get_ui_spec#/methods/get_ui_spec/returns/$defs/UiSpecRecord","method_result:get_ui_workspace#/methods/get_ui_workspace/returns/$defs/UiSpecRecord","method_result:handle_ui_event#/methods/handle_ui_event/returns/$defs/UiSpecRecord","method_result:list_ui_specs#/methods/list_ui_specs/returns/$defs/UiSpecRecord","method_result:recover_ui_workspace#/methods/recover_ui_workspace/returns/$defs/UiSpecRecord","method_result:update_ui_spec#/methods/update_ui_spec/returns/$defs/UiSpecRecord"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_result:create_ui_spec#/methods/create_ui_spec/returns/$defs/UiSpecRecord/additionalProperties","method_result:get_ui_spec#/methods/get_ui_spec/returns/$defs/UiSpecRecord/additionalProperties","method_result:get_ui_workspace#/methods/get_ui_workspace/returns/$defs/UiSpecRecord/additionalProperties","method_result:handle_ui_event#/methods/handle_ui_event/returns/$defs/UiSpecRecord/additionalProperties","method_result:list_ui_specs#/methods/list_ui_specs/returns/$defs/UiSpecRecord/additionalProperties","method_result:recover_ui_workspace#/methods/recover_ui_workspace/returns/$defs/UiSpecRecord/additionalProperties","method_result:update_ui_spec#/methods/update_ui_spec/returns/$defs/UiSpecRecord/additionalProperties"]},
{"run":0,"category":3,"type":[9,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:create_ui_spec#/methods/create_ui_spec/returns/$defs/UiSpecRecord/properties/catalog_hash","method_result:get_ui_spec#/methods/get_ui_spec/returns/$defs/UiSpecRecord/properties/catalog_hash","method_result:get_ui_workspace#/methods/get_ui_workspace/returns/$defs/UiSpecRecord/properties/catalog_hash","method_result:handle_ui_event#/methods/handle_ui_event/returns/$defs/UiSpecRecord/properties/catalog_hash","method_result:list_ui_specs#/methods/list_ui_specs/returns/$defs/UiSpecRecord/properties/catalog_hash","method_result:recover_ui_workspace#/methods/recover_ui_workspace/returns/$defs/UiSpecRecord/properties/catalog_hash","method_result:update_ui_spec#/methods/update_ui_spec/returns/$defs/UiSpecRecord/properties/catalog_hash"]},
{"run":0,"category":6,"type":[12,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:create_ui_spec#/methods/create_ui_spec/returns/$defs/UiSpecRecord/properties/created_at","method_result:get_ui_spec#/methods/get_ui_spec/returns/$defs/UiSpecRecord/properties/created_at","method_result:get_ui_workspace#/methods/get_ui_workspace/returns/$defs/UiSpecRecord/properties/created_at","method_result:handle_ui_event#/methods/handle_ui_event/returns/$defs/UiSpecRecord/properties/created_at","method_result:list_ui_specs#/methods/list_ui_specs/returns/$defs/UiSpecRecord/properties/created_at","method_result:recover_ui_workspace#/methods/recover_ui_workspace/returns/$defs/UiSpecRecord/properties/created_at","method_result:update_ui_spec#/methods/update_ui_spec/returns/$defs/UiSpecRecord/properties/created_at"]},
{"run":0,"category":3,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:create_ui_spec#/methods/create_ui_spec/returns/$defs/UiSpecRecord/properties/id","method_result:get_ui_spec#/methods/get_ui_spec/returns/$defs/UiSpecRecord/properties/id","method_result:get_ui_workspace#/methods/get_ui_workspace/returns/$defs/UiSpecRecord/properties/id","method_result:handle_ui_event#/methods/handle_ui_event/returns/$defs/UiSpecRecord/properties/id","method_result:list_ui_specs#/methods/list_ui_specs/returns/$defs/UiSpecRecord/properties/id","method_result:recover_ui_workspace#/methods/recover_ui_workspace/returns/$defs/UiSpecRecord/properties/id","method_result:update_ui_spec#/methods/update_ui_spec/returns/$defs/UiSpecRecord/properties/id"]},
{"run":0,"category":3,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:create_ui_spec#/methods/create_ui_spec/returns/$defs/UiSpecRecord/properties/revision","method_result:get_ui_spec#/methods/get_ui_spec/returns/$defs/UiSpecRecord/properties/revision","method_result:get_ui_workspace#/methods/get_ui_workspace/returns/$defs/UiSpecRecord/properties/revision","method_result:handle_ui_event#/methods/handle_ui_event/returns/$defs/UiSpecRecord/properties/revision","method_result:list_ui_specs#/methods/list_ui_specs/returns/$defs/UiSpecRecord/properties/revision","method_result:recover_ui_workspace#/methods/recover_ui_workspace/returns/$defs/UiSpecRecord/properties/revision","method_result:update_ui_spec#/methods/update_ui_spec/returns/$defs/UiSpecRecord/properties/revision"]},
{"run":0,"secret":["no",20,"model"],"personal":["no",20,"model"],"restricted":"unresolved","targets":["method_result:create_ui_spec#/methods/create_ui_spec/returns/$defs/UiSpecRecord/properties/spec","method_result:get_ui_spec#/methods/get_ui_spec/returns/$defs/UiSpecRecord/properties/spec","method_result:get_ui_workspace#/methods/get_ui_workspace/returns/$defs/UiSpecRecord/properties/spec","method_result:handle_ui_event#/methods/handle_ui_event/returns/$defs/UiSpecRecord/properties/spec","method_result:list_ui_specs#/methods/list_ui_specs/returns/$defs/UiSpecRecord/properties/spec","method_result:recover_ui_workspace#/methods/recover_ui_workspace/returns/$defs/UiSpecRecord/properties/spec","method_result:update_ui_spec#/methods/update_ui_spec/returns/$defs/UiSpecRecord/properties/spec"]},
{"run":0,"category":2,"type":[2,1000],"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:create_ui_spec#/methods/create_ui_spec/returns/$defs/UiSpecRecord/properties/tags","method_result:get_ui_spec#/methods/get_ui_spec/returns/$defs/UiSpecRecord/properties/tags","method_result:get_ui_workspace#/methods/get_ui_workspace/returns/$defs/UiSpecRecord/properties/tags","method_result:handle_ui_event#/methods/handle_ui_event/returns/$defs/UiSpecRecord/properties/tags","method_result:list_ui_specs#/methods/list_ui_specs/returns/$defs/UiSpecRecord/properties/tags","method_result:recover_ui_workspace#/methods/recover_ui_workspace/returns/$defs/UiSpecRecord/properties/tags","method_result:update_ui_spec#/methods/update_ui_spec/returns/$defs/UiSpecRecord/properties/tags"]},
{"run":0,"category":2,"type":[2,890],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:create_ui_spec#/methods/create_ui_spec/returns/$defs/UiSpecRecord/properties/tags/items","method_result:get_ui_spec#/methods/get_ui_spec/returns/$defs/UiSpecRecord/properties/tags/items","method_result:get_ui_workspace#/methods/get_ui_workspace/returns/$defs/UiSpecRecord/properties/tags/items","method_result:handle_ui_event#/methods/handle_ui_event/returns/$defs/UiSpecRecord/properties/tags/items","method_result:list_ui_specs#/methods/list_ui_specs/returns/$defs/UiSpecRecord/properties/tags/items","method_result:recover_ui_workspace#/methods/recover_ui_workspace/returns/$defs/UiSpecRecord/properties/tags/items","method_result:update_ui_spec#/methods/update_ui_spec/returns/$defs/UiSpecRecord/properties/tags/items"]},
{"run":0,"category":6,"type":[12,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:create_ui_spec#/methods/create_ui_spec/returns/$defs/UiSpecRecord/properties/updated_at","method_result:get_ui_spec#/methods/get_ui_spec/returns/$defs/UiSpecRecord/properties/updated_at","method_result:get_ui_workspace#/methods/get_ui_workspace/returns/$defs/UiSpecRecord/properties/updated_at","method_result:handle_ui_event#/methods/handle_ui_event/returns/$defs/UiSpecRecord/properties/updated_at","method_result:list_ui_specs#/methods/list_ui_specs/returns/$defs/UiSpecRecord/properties/updated_at","method_result:recover_ui_workspace#/methods/recover_ui_workspace/returns/$defs/UiSpecRecord/properties/updated_at","method_result:update_ui_spec#/methods/update_ui_spec/returns/$defs/UiSpecRecord/properties/updated_at"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:create_ui_spec#/methods/create_ui_spec/returns/additionalProperties"]},
{"run":0,"category":3,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:create_ui_spec#/methods/create_ui_spec/returns/properties/document_revision"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",20,"contents"],"restricted":"unresolved","targets":["method_result:create_ui_spec#/methods/create_ui_spec/returns/properties/spec"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:decide_ui_proposal#/methods/decide_ui_proposal/returns"]},
{"run":0,"category":2,"type":[3,990],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:decide_ui_proposal#/methods/decide_ui_proposal/returns/$defs/UiProposalDisposition"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:decide_ui_proposal#/methods/decide_ui_proposal/returns/additionalProperties"]},
{"run":0,"category":2,"type":[3,950],"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:decide_ui_proposal#/methods/decide_ui_proposal/returns/properties/disposition"]},
{"run":0,"category":3,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:decide_ui_proposal#/methods/decide_ui_proposal/returns/properties/proposal_id"]},
{"run":0,"category":3,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:decide_ui_proposal#/methods/decide_ui_proposal/returns/properties/revision"]},
{"run":0,"secret":["no",50,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_result:delete_ui_job#/methods/delete_ui_job/returns"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:delete_ui_job#/methods/delete_ui_job/returns/additionalProperties"]},
{"run":0,"category":3,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:delete_ui_job#/methods/delete_ui_job/returns/properties/deleted_revision"]},
{"run":0,"category":3,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:delete_ui_job#/methods/delete_ui_job/returns/properties/document_revision"]},
{"run":0,"category":3,"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:delete_ui_job#/methods/delete_ui_job/returns/properties/job_id"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_result:delete_ui_spec#/methods/delete_ui_spec/returns"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:delete_ui_spec#/methods/delete_ui_spec/returns/additionalProperties"]},
{"run":0,"category":3,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:delete_ui_spec#/methods/delete_ui_spec/returns/properties/deleted_revision"]},
{"run":0,"category":3,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:delete_ui_spec#/methods/delete_ui_spec/returns/properties/document_revision"]},
{"run":0,"category":3,"type":[6,760],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:delete_ui_spec#/methods/delete_ui_spec/returns/properties/spec_id"]},
{"run":0,"secret":["no",80,"contents"],"personal":["no",70,"contents"],"restricted":"no","targets":["method_result:get_ui_job#/methods/get_ui_job/returns"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:get_ui_job#/methods/get_ui_job/returns/$defs/UiGenerationJob","method_result:get_ui_workspace#/methods/get_ui_workspace/returns/$defs/UiGenerationJob","method_result:recover_ui_workspace#/methods/recover_ui_workspace/returns/$defs/UiGenerationJob"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_result:get_ui_job#/methods/get_ui_job/returns/$defs/UiGenerationJob/additionalProperties","method_result:get_ui_workspace#/methods/get_ui_workspace/returns/$defs/UiGenerationJob/additionalProperties","method_result:recover_ui_workspace#/methods/recover_ui_workspace/returns/$defs/UiGenerationJob/additionalProperties"]},
{"run":0,"category":2,"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:get_ui_job#/methods/get_ui_job/returns/$defs/UiGenerationJob/properties/error_code","method_result:get_ui_workspace#/methods/get_ui_workspace/returns/$defs/UiGenerationJob/properties/error_code","method_result:recover_ui_workspace#/methods/recover_ui_workspace/returns/$defs/UiGenerationJob/properties/error_code"]},
{"run":0,"category":2,"type":[3,1000],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:get_ui_job#/methods/get_ui_job/returns/$defs/UiGenerationJob/properties/error_code/anyOf/0","method_result:get_ui_workspace#/methods/get_ui_workspace/returns/$defs/UiGenerationJob/properties/error_code/anyOf/0","method_result:recover_ui_workspace#/methods/recover_ui_workspace/returns/$defs/UiGenerationJob/properties/error_code/anyOf/0"]},
{"run":0,"category":2,"secret":["no",0,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:get_ui_job#/methods/get_ui_job/returns/$defs/UiGenerationJob/properties/error_code/anyOf/1","method_result:get_ui_workspace#/methods/get_ui_workspace/returns/$defs/UiGenerationJob/properties/error_code/anyOf/1","method_result:recover_ui_workspace#/methods/recover_ui_workspace/returns/$defs/UiGenerationJob/properties/error_code/anyOf/1"]},
{"run":0,"category":3,"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_ui_job#/methods/get_ui_job/returns/$defs/UiGenerationJob/properties/id","method_result:get_ui_workspace#/methods/get_ui_workspace/returns/$defs/UiGenerationJob/properties/id","method_result:recover_ui_workspace#/methods/recover_ui_workspace/returns/$defs/UiGenerationJob/properties/id"]},
{"run":0,"category":3,"type":[9,1000],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:get_ui_job#/methods/get_ui_job/returns/$defs/UiGenerationJob/properties/prompt_digest","method_result:get_ui_workspace#/methods/get_ui_workspace/returns/$defs/UiGenerationJob/properties/prompt_digest","method_result:recover_ui_workspace#/methods/recover_ui_workspace/returns/$defs/UiGenerationJob/properties/prompt_digest"]},
{"run":0,"category":6,"type":[12,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_ui_job#/methods/get_ui_job/returns/$defs/UiGenerationJob/properties/requested_at","method_result:get_ui_workspace#/methods/get_ui_workspace/returns/$defs/UiGenerationJob/properties/requested_at","method_result:recover_ui_workspace#/methods/recover_ui_workspace/returns/$defs/UiGenerationJob/properties/requested_at"]},
{"run":0,"category":3,"type":[6,750],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_ui_job#/methods/get_ui_job/returns/$defs/UiGenerationJob/properties/result_spec_id","method_result:get_ui_workspace#/methods/get_ui_workspace/returns/$defs/UiGenerationJob/properties/result_spec_id","method_result:recover_ui_workspace#/methods/recover_ui_workspace/returns/$defs/UiGenerationJob/properties/result_spec_id"]},
{"run":0,"category":3,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_ui_job#/methods/get_ui_job/returns/$defs/UiGenerationJob/properties/revision","method_result:get_ui_workspace#/methods/get_ui_workspace/returns/$defs/UiGenerationJob/properties/revision","method_result:recover_ui_workspace#/methods/recover_ui_workspace/returns/$defs/UiGenerationJob/properties/revision"]},
{"run":0,"category":2,"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:get_ui_job#/methods/get_ui_job/returns/$defs/UiGenerationJob/properties/status","method_result:get_ui_workspace#/methods/get_ui_workspace/returns/$defs/UiGenerationJob/properties/status","method_result:recover_ui_workspace#/methods/recover_ui_workspace/returns/$defs/UiGenerationJob/properties/status"]},
{"run":0,"category":6,"type":[12,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_ui_job#/methods/get_ui_job/returns/$defs/UiGenerationJob/properties/updated_at","method_result:get_ui_workspace#/methods/get_ui_workspace/returns/$defs/UiGenerationJob/properties/updated_at","method_result:recover_ui_workspace#/methods/recover_ui_workspace/returns/$defs/UiGenerationJob/properties/updated_at"]},
{"run":0,"category":2,"type":[3,920],"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:get_ui_job#/methods/get_ui_job/returns/$defs/UiJobFailureCode","method_result:get_ui_workspace#/methods/get_ui_workspace/returns/$defs/UiJobFailureCode","method_result:recover_ui_workspace#/methods/recover_ui_workspace/returns/$defs/UiJobFailureCode","state#/fields/jobs/field_type/map/json_schema/$defs/UiJobFailureCode"]},
{"run":0,"category":2,"type":[3,970],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_ui_job#/methods/get_ui_job/returns/$defs/UiJobFailureCode/oneOf/0","method_result:get_ui_workspace#/methods/get_ui_workspace/returns/$defs/UiJobFailureCode/oneOf/0","method_result:recover_ui_workspace#/methods/recover_ui_workspace/returns/$defs/UiJobFailureCode/oneOf/0","state#/fields/jobs/field_type/map/json_schema/$defs/UiJobFailureCode/oneOf/0"]},
{"run":0,"category":2,"type":[3,760],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_ui_job#/methods/get_ui_job/returns/$defs/UiJobFailureCode/oneOf/1","method_result:get_ui_workspace#/methods/get_ui_workspace/returns/$defs/UiJobFailureCode/oneOf/1","method_result:recover_ui_workspace#/methods/recover_ui_workspace/returns/$defs/UiJobFailureCode/oneOf/1","state#/fields/jobs/field_type/map/json_schema/$defs/UiJobFailureCode/oneOf/1"]},
{"run":0,"category":2,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_ui_job#/methods/get_ui_job/returns/$defs/UiJobStatus","method_result:get_ui_workspace#/methods/get_ui_workspace/returns/$defs/UiJobStatus","method_result:recover_ui_workspace#/methods/recover_ui_workspace/returns/$defs/UiJobStatus","state#/fields/jobs/field_type/map/json_schema/$defs/UiJobStatus"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_result:get_ui_job#/methods/get_ui_job/returns/additionalProperties"]},
{"run":0,"secret":["no",40,"contents"],"personal":["no",80,"contents"],"restricted":"no","targets":["method_result:get_ui_job#/methods/get_ui_job/returns/properties/job"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_result:get_ui_job#/methods/get_ui_job/returns/properties/job/anyOf/0"]},
{"run":0,"category":7,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:get_ui_job#/methods/get_ui_job/returns/properties/job/anyOf/1"]},
{"run":0,"secret":["unresolved",30,"contents"],"personal":["unresolved",40,"contents"],"restricted":"unresolved","targets":["method_result:get_ui_spec#/methods/get_ui_spec/returns"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:get_ui_spec#/methods/get_ui_spec/returns/additionalProperties"]},
{"run":0,"category":2,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:get_ui_spec#/methods/get_ui_spec/returns/properties/render_admitted"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",20,"contents"],"restricted":"unresolved","targets":["method_result:get_ui_spec#/methods/get_ui_spec/returns/properties/spec"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",20,"contents"],"restricted":"unresolved","targets":["method_result:get_ui_spec#/methods/get_ui_spec/returns/properties/spec/anyOf/0"]},
{"run":0,"category":2,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:get_ui_spec#/methods/get_ui_spec/returns/properties/spec/anyOf/1"]},
{"run":0,"secret":["unresolved",80,"contents"],"personal":["unresolved",100,"contents"],"restricted":"unresolved","targets":["method_result:get_ui_workspace#/methods/get_ui_workspace/returns"]},
{"run":0,"secret":["unresolved",70,"contents"],"personal":["unresolved",470,"contents"],"restricted":"unresolved","targets":["method_result:get_ui_workspace#/methods/get_ui_workspace/returns/$defs/UiWorkspaceProjection","method_result:recover_ui_workspace#/methods/recover_ui_workspace/returns/$defs/UiWorkspaceProjection"]},
{"run":0,"secret":["no",40,"schema"],"personal":["no",50,"schema"],"restricted":"no","targets":["method_result:get_ui_workspace#/methods/get_ui_workspace/returns/$defs/UiWorkspaceProjection/additionalProperties","method_result:recover_ui_workspace#/methods/recover_ui_workspace/returns/$defs/UiWorkspaceProjection/additionalProperties"]},
{"run":0,"category":3,"type":[9,990],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_ui_workspace#/methods/get_ui_workspace/returns/$defs/UiWorkspaceProjection/properties/catalog_hash","method_result:recover_ui_workspace#/methods/recover_ui_workspace/returns/$defs/UiWorkspaceProjection/properties/catalog_hash"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",30,"contents"],"restricted":"unresolved","targets":["method_result:get_ui_workspace#/methods/get_ui_workspace/returns/$defs/UiWorkspaceProjection/properties/jobs","method_result:recover_ui_workspace#/methods/recover_ui_workspace/returns/$defs/UiWorkspaceProjection/properties/jobs"]},
{"run":0,"secret":["unresolved",30,"contents"],"personal":["unresolved",20,"contents"],"restricted":"unresolved","targets":["method_result:get_ui_workspace#/methods/get_ui_workspace/returns/$defs/UiWorkspaceProjection/properties/jobs/additionalProperties","method_result:recover_ui_workspace#/methods/recover_ui_workspace/returns/$defs/UiWorkspaceProjection/properties/jobs/additionalProperties"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",20,"contents"],"restricted":"unresolved","targets":["method_result:get_ui_workspace#/methods/get_ui_workspace/returns/$defs/UiWorkspaceProjection/properties/specs","method_result:recover_ui_workspace#/methods/recover_ui_workspace/returns/$defs/UiWorkspaceProjection/properties/specs"]},
{"run":0,"secret":["unresolved",50,"contents"],"personal":["unresolved",30,"contents"],"restricted":"unresolved","targets":["method_result:get_ui_workspace#/methods/get_ui_workspace/returns/$defs/UiWorkspaceProjection/properties/specs/additionalProperties","method_result:recover_ui_workspace#/methods/recover_ui_workspace/returns/$defs/UiWorkspaceProjection/properties/specs/additionalProperties"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",20,"contents"],"restricted":"unresolved","targets":["method_result:get_ui_workspace#/methods/get_ui_workspace/returns/$defs/UiWorkspaceProjection/properties/tags","method_result:recover_ui_workspace#/methods/recover_ui_workspace/returns/$defs/UiWorkspaceProjection/properties/tags"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",30,"contents"],"restricted":"unresolved","targets":["method_result:get_ui_workspace#/methods/get_ui_workspace/returns/$defs/UiWorkspaceProjection/properties/tags/additionalProperties","method_result:recover_ui_workspace#/methods/recover_ui_workspace/returns/$defs/UiWorkspaceProjection/properties/tags/additionalProperties"]},
{"run":0,"category":3,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_ui_workspace#/methods/get_ui_workspace/returns/$defs/UiWorkspaceProjection/properties/taxonomy_revision","method_result:recover_ui_workspace#/methods/recover_ui_workspace/returns/$defs/UiWorkspaceProjection/properties/taxonomy_revision"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",30,"contents"],"restricted":"unresolved","targets":["method_result:get_ui_workspace#/methods/get_ui_workspace/returns/$defs/UiWorkspaceRecovery","method_result:recover_ui_workspace#/methods/recover_ui_workspace/returns/$defs/UiWorkspaceRecovery"]},
{"run":0,"secret":["no",50,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_result:get_ui_workspace#/methods/get_ui_workspace/returns/$defs/UiWorkspaceRecovery/additionalProperties","method_result:recover_ui_workspace#/methods/recover_ui_workspace/returns/$defs/UiWorkspaceRecovery/additionalProperties"]},
{"run":0,"category":3,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_ui_workspace#/methods/get_ui_workspace/returns/$defs/UiWorkspaceRecovery/properties/document_revision","method_result:recover_ui_workspace#/methods/recover_ui_workspace/returns/$defs/UiWorkspaceRecovery/properties/document_revision"]},
{"run":0,"secret":["unresolved",40,"contents"],"personal":["unresolved",50,"contents"],"restricted":"unresolved","targets":["method_result:get_ui_workspace#/methods/get_ui_workspace/returns/$defs/UiWorkspaceRecovery/properties/projection","method_result:recover_ui_workspace#/methods/recover_ui_workspace/returns/$defs/UiWorkspaceRecovery/properties/projection"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_result:get_ui_workspace#/methods/get_ui_workspace/returns/additionalProperties"]},
{"run":0,"secret":["unresolved",50,"contents"],"personal":["unresolved",60,"contents"],"restricted":"unresolved","targets":["method_result:get_ui_workspace#/methods/get_ui_workspace/returns/properties/workspace"]},
{"run":0,"secret":["unresolved",130,"contents"],"personal":["unresolved",70,"contents"],"restricted":"unresolved","targets":["method_result:get_ui_workspace#/methods/get_ui_workspace/returns/properties/workspace/anyOf/0"]},
{"run":0,"category":7,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:get_ui_workspace#/methods/get_ui_workspace/returns/properties/workspace/anyOf/1"]},
{"run":0,"secret":["unresolved",60,"contents"],"personal":["unresolved",90,"contents"],"restricted":"unresolved","targets":["method_result:handle_ui_event#/methods/handle_ui_event/returns"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_result:handle_ui_event#/methods/handle_ui_event/returns/additionalProperties"]},
{"run":0,"category":2,"type":[3,800],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:handle_ui_event#/methods/handle_ui_event/returns/properties/action"]},
{"run":0,"category":3,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:handle_ui_event#/methods/handle_ui_event/returns/properties/document_revision"]},
{"run":0,"category":3,"secret":["no",20,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_result:handle_ui_event#/methods/handle_ui_event/returns/properties/event"]},
{"run":0,"secret":["unresolved",30,"contents"],"personal":["unresolved",40,"contents"],"restricted":"unresolved","targets":["method_result:handle_ui_event#/methods/handle_ui_event/returns/properties/spec"]},
{"run":0,"secret":["no",50,"contents"],"personal":["no",50,"contents"],"restricted":"no","targets":["method_result:list_perspectives#/methods/list_perspectives/returns"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",70,"contents"],"restricted":"no","targets":["method_result:list_perspectives#/methods/list_perspectives/returns/$defs/PerspectiveSummary"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",70,"schema"],"restricted":"no","targets":["method_result:list_perspectives#/methods/list_perspectives/returns/$defs/PerspectiveSummary/additionalProperties"]},
{"run":0,"category":3,"secret":["no",10,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_result:list_perspectives#/methods/list_perspectives/returns/$defs/PerspectiveSummary/properties/id"]},
{"run":0,"category":0,"type":[13,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:list_perspectives#/methods/list_perspectives/returns/$defs/PerspectiveSummary/properties/tag_count"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_result:list_perspectives#/methods/list_perspectives/returns/additionalProperties"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_result:list_perspectives#/methods/list_perspectives/returns/properties/perspectives"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",60,"contents"],"restricted":"no","targets":["method_result:list_perspectives#/methods/list_perspectives/returns/properties/perspectives/items"]},
{"run":0,"category":3,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:list_perspectives#/methods/list_perspectives/returns/properties/taxonomy_revision"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_result:list_tags#/methods/list_tags/returns"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:list_tags#/methods/list_tags/returns/additionalProperties"]},
{"run":0,"category":2,"type":[2,820],"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:list_tags#/methods/list_tags/returns/properties/tags"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:list_tags#/methods/list_tags/returns/properties/tags/items"]},
{"run":0,"category":3,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:list_tags#/methods/list_tags/returns/properties/taxonomy_revision"]},
{"run":0,"secret":["unresolved",30,"contents"],"personal":["unresolved",20,"contents"],"restricted":"unresolved","targets":["method_result:list_ui_specs#/methods/list_ui_specs/returns"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:list_ui_specs#/methods/list_ui_specs/returns/$defs/UiListedSpec"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:list_ui_specs#/methods/list_ui_specs/returns/$defs/UiListedSpec/additionalProperties"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:list_ui_specs#/methods/list_ui_specs/returns/$defs/UiListedSpec/properties/record"]},
{"run":0,"category":8,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:list_ui_specs#/methods/list_ui_specs/returns/$defs/UiListedSpec/properties/render_admitted"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:list_ui_specs#/methods/list_ui_specs/returns/additionalProperties"]},
{"run":0,"category":3,"type":[8,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:list_ui_specs#/methods/list_ui_specs/returns/properties/next_cursor"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:list_ui_specs#/methods/list_ui_specs/returns/properties/specs"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:list_ui_specs#/methods/list_ui_specs/returns/properties/specs/items"]},
{"run":0,"secret":["no",40,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_result:rebind_ui_renderer#/methods/rebind_ui_renderer/returns"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:rebind_ui_renderer#/methods/rebind_ui_renderer/returns/additionalProperties"]},
{"run":0,"category":3,"type":[9,990],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:rebind_ui_renderer#/methods/rebind_ui_renderer/returns/properties/catalog_hash"]},
{"run":0,"category":3,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:rebind_ui_renderer#/methods/rebind_ui_renderer/returns/properties/document_revision"]},
{"run":0,"category":3,"type":[9,930],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:rebind_ui_renderer#/methods/rebind_ui_renderer/returns/properties/previous_catalog_hash"]},
{"run":0,"secret":["unresolved",150,"contents"],"personal":["unresolved",70,"contents"],"restricted":"unresolved","targets":["method_result:recover_ui_workspace#/methods/recover_ui_workspace/returns"]},
{"run":0,"secret":["no",60,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:recover_ui_workspace#/methods/recover_ui_workspace/returns/additionalProperties"]},
{"run":0,"secret":["unresolved",100,"contents"],"personal":["unresolved",60,"contents"],"restricted":"unresolved","targets":["method_result:recover_ui_workspace#/methods/recover_ui_workspace/returns/properties/workspace"]},
{"run":0,"secret":["unresolved",90,"contents"],"personal":["unresolved",50,"contents"],"restricted":"unresolved","targets":["method_result:recover_ui_workspace#/methods/recover_ui_workspace/returns/properties/workspace/anyOf/0"]},
{"run":0,"category":7,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:recover_ui_workspace#/methods/recover_ui_workspace/returns/properties/workspace/anyOf/1"]},
{"run":0,"secret":["no",60,"contents"],"personal":["no",60,"contents"],"restricted":"no","targets":["method_result:register_tag#/methods/register_tag/returns"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:register_tag#/methods/register_tag/returns/additionalProperties"]},
{"run":0,"category":2,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:register_tag#/methods/register_tag/returns/properties/created"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:register_tag#/methods/register_tag/returns/properties/tag"]},
{"run":0,"category":3,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:register_tag#/methods/register_tag/returns/properties/taxonomy_revision"]},
{"run":0,"secret":["unresolved",30,"contents"],"personal":["unresolved",40,"contents"],"restricted":"unresolved","targets":["method_result:update_ui_spec#/methods/update_ui_spec/returns"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:update_ui_spec#/methods/update_ui_spec/returns/additionalProperties"]},
{"run":0,"category":3,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:update_ui_spec#/methods/update_ui_spec/returns/properties/document_revision"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",20,"contents"],"restricted":"unresolved","targets":["method_result:update_ui_spec#/methods/update_ui_spec/returns/properties/spec"]},
{"run":0,"category":9,"type":[14,990],"secret":["no",10,"panel"],"personal":["yes",680,"tiebreak"],"restricted":"yes","reasons":[0],"targets":["state#/fields/actor_id"]},
{"run":0,"category":4,"type":[15,990],"secret":["no",100,"panel"],"personal":["no",10,"panel"],"restricted":"no","targets":["state#/fields/capability_id"]},
{"run":0,"category":3,"type":[9,990],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/catalog_hash"]},
{"run":0,"category":3,"type":[5,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/document_revision"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["state#/fields/gallery"]},
{"run":0,"category":0,"type":[13,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/gallery/field_type/object/spec_count"]},
{"run":0,"category":10,"type":[16,990],"secret":["no",20,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/gallery/field_type/object/specs_path"]},
{"run":0,"category":0,"type":[13,990],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/gallery/field_type/object/target_count"]},
{"run":0,"secret":["no",50,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["state#/fields/jobs"]},
{"run":0,"secret":["no",60,"contents"],"personal":["no",70,"contents"],"restricted":"no","targets":["state#/fields/jobs/field_type/map"]},
{"run":0,"category":3,"secret":["no",20,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/jobs/field_type/map/@key"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["state#/fields/jobs/field_type/map/json_schema"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["state#/fields/jobs/field_type/map/json_schema/additionalProperties"]},
{"run":0,"category":2,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["state#/fields/jobs/field_type/map/json_schema/properties/error_code"]},
{"run":0,"category":2,"type":[3,980],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["state#/fields/jobs/field_type/map/json_schema/properties/error_code/anyOf/0"]},
{"run":0,"category":2,"secret":["no",0,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["state#/fields/jobs/field_type/map/json_schema/properties/error_code/anyOf/1"]},
{"run":0,"category":3,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/jobs/field_type/map/json_schema/properties/id"]},
{"run":0,"category":3,"type":[9,1000],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/jobs/field_type/map/json_schema/properties/prompt_digest"]},
{"run":0,"category":6,"type":[12,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/jobs/field_type/map/json_schema/properties/requested_at"]},
{"run":0,"category":3,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/jobs/field_type/map/json_schema/properties/result_spec_id"]},
{"run":0,"category":3,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/jobs/field_type/map/json_schema/properties/revision"]},
{"run":0,"category":2,"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["state#/fields/jobs/field_type/map/json_schema/properties/status"]},
{"run":0,"category":6,"type":[12,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/jobs/field_type/map/json_schema/properties/updated_at"]},
{"run":0,"category":3,"type":[17,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/llm_plugin"]},
{"run":0,"category":2,"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["state#/fields/perspectives"]},
{"run":0,"secret":["no",20,"model"],"personal":["no",60,"model"],"restricted":"no","targets":["state#/fields/perspectives/field_type/array"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["state#/fields/routing"]},
{"run":0,"category":8,"secret":["no",10,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["state#/fields/routing/field_type/object/subid_classification"]},
{"run":0,"category":8,"secret":["no",10,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["state#/fields/routing/field_type/object/tag_routing"]},
{"run":0,"category":10,"type":[16,980],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/routing/field_type/object/xray_config_path"]},
{"run":0,"category":3,"type":[18,940],"secret":["no",40,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/source_locator"]},
{"run":0,"category":3,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/source_system"]},
{"run":0,"secret":["unresolved",30,"contents"],"personal":["unresolved",40,"contents"],"restricted":"unresolved","targets":["state#/fields/specs"]},
{"run":0,"secret":["unresolved",40,"contents"],"personal":["unresolved",30,"contents"],"restricted":"unresolved","targets":["state#/fields/specs/field_type/map"]},
{"run":0,"category":3,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/specs/field_type/map/@key"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",20,"contents"],"restricted":"unresolved","targets":["state#/fields/specs/field_type/map/json_schema"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["state#/fields/specs/field_type/map/json_schema/additionalProperties"]},
{"run":0,"category":3,"type":[9,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/specs/field_type/map/json_schema/properties/catalog_hash"]},
{"run":0,"category":6,"type":[12,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/specs/field_type/map/json_schema/properties/created_at"]},
{"run":0,"category":3,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/specs/field_type/map/json_schema/properties/id"]},
{"run":0,"category":3,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/specs/field_type/map/json_schema/properties/revision"]},
{"run":0,"secret":["no",30,"model"],"personal":["no",30,"model"],"restricted":"unresolved","targets":["state#/fields/specs/field_type/map/json_schema/properties/spec"]},
{"run":0,"category":2,"type":[2,1000],"secret":["no",10,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["state#/fields/specs/field_type/map/json_schema/properties/tags"]},
{"run":0,"category":2,"type":[2,900],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/specs/field_type/map/json_schema/properties/tags/items"]},
{"run":0,"category":6,"type":[12,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/specs/field_type/map/json_schema/properties/updated_at"]},
{"run":0,"category":2,"type":[3,790],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/status"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["state#/fields/tags"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["state#/fields/tags/field_type/map"]},
{"run":0,"category":10,"secret":["no",10,"model"],"personal":["no",50,"model"],"restricted":"no","targets":["state#/fields/tags/field_type/map/@key"]},
{"run":0,"category":1,"type":[10,990],"secret":["no",10,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["state#/fields/tags/field_type/map/object/description"]},
{"run":0,"category":3,"secret":["no",0,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/tags/field_type/map/object/id"]},
{"run":0,"category":2,"type":[2,1000],"secret":["no",0,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["state#/fields/tags/field_type/map/object/keywords"]},
{"run":0,"category":2,"type":[2,940],"secret":["no",10,"model"],"personal":["no",60,"model"],"restricted":"no","targets":["state#/fields/tags/field_type/map/object/keywords/field_type/array"]},
{"run":0,"category":1,"type":[1,900],"secret":["no",10,"model"],"personal":["no",40,"model"],"restricted":"no","targets":["state#/fields/tags/field_type/map/object/label"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",50,"contents"],"restricted":"no","targets":["state#/fields/tags/field_type/map/object/perspectives"]},
{"run":0,"category":2,"secret":["no",10,"model"],"personal":["no",60,"model"],"restricted":"no","targets":["state#/fields/tags/field_type/map/object/perspectives/field_type/array"]},
{"run":0,"category":3,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/taxonomy_revision"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",90,"contents"],"restricted":"yes","reasons":[1],"targets":["state#/fields/ui_proposals"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",50,"contents"],"restricted":"yes","reasons":[1],"targets":["state#/fields/ui_proposals/field_type/map"]},
{"run":0,"category":2,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/ui_proposals/field_type/map/@key"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",50,"contents"],"restricted":"yes","reasons":[1],"targets":["state#/fields/ui_proposals/field_type/map/json_schema"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"yes","reasons":[1],"targets":["state#/fields/ui_proposals/field_type/map/json_schema/$defs/UiProposalAction"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["state#/fields/ui_proposals/field_type/map/json_schema/$defs/UiProposalAction/additionalProperties"]},
{"run":0,"secret":["no",90,"model"],"personal":["no",40,"model"],"restricted":"unresolved","targets":["state#/fields/ui_proposals/field_type/map/json_schema/$defs/UiProposalAction/properties/arguments"]},
{"run":0,"category":3,"type":[9,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/ui_proposals/field_type/map/json_schema/$defs/UiProposalAction/properties/arguments_digest"]},
{"run":0,"category":3,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/ui_proposals/field_type/map/json_schema/$defs/UiProposalAction/properties/binding_revision"]},
{"run":0,"category":7,"type":[19,900],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/ui_proposals/field_type/map/json_schema/$defs/UiProposalAction/properties/method"]},
{"run":0,"category":3,"type":[17,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/ui_proposals/field_type/map/json_schema/$defs/UiProposalAction/properties/plugin"]},
{"run":0,"category":3,"type":[20,970],"secret":["no",30,"model"],"personal":["no",40,"model"],"restricted":"unresolved","targets":["state#/fields/ui_proposals/field_type/map/json_schema/$defs/UiProposalAction/properties/resource"]},
{"run":0,"category":3,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/ui_proposals/field_type/map/json_schema/$defs/UiProposalAction/properties/resources_revision"]},
{"run":0,"category":3,"type":[9,990],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/ui_proposals/field_type/map/json_schema/$defs/UiProposalAction/properties/schema_hash"]},
{"run":0,"category":2,"type":[3,980],"secret":["no",10,"model"],"personal":["no",150,"model"],"restricted":"no","targets":["state#/fields/ui_proposals/field_type/map/json_schema/$defs/UiProposalAction/properties/scope"]},
{"run":0,"category":10,"type":[21,850],"secret":["no",10,"model"],"personal":["no",120,"model"],"restricted":"yes","reasons":[1],"targets":["state#/fields/ui_proposals/field_type/map/json_schema/$defs/UiProposalAction/properties/target"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",770,"contents"],"restricted":"unresolved","targets":["state#/fields/ui_proposals/field_type/map/json_schema/$defs/UiProposalDecisionRecord"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",60,"schema"],"restricted":"no","targets":["state#/fields/ui_proposals/field_type/map/json_schema/$defs/UiProposalDecisionRecord/additionalProperties"]},
{"run":0,"category":6,"type":[12,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/ui_proposals/field_type/map/json_schema/$defs/UiProposalDecisionRecord/properties/decided_at"]},
{"run":0,"category":7,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/ui_proposals/field_type/map/json_schema/$defs/UiProposalDecisionRecord/properties/operation_id"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["state#/fields/ui_proposals/field_type/map/json_schema/$defs/UiProposalOrigin"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",130,"contents"],"restricted":"no","targets":["state#/fields/ui_proposals/field_type/map/json_schema/$defs/UiProposalOrigin/oneOf/0"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",60,"schema"],"restricted":"no","targets":["state#/fields/ui_proposals/field_type/map/json_schema/$defs/UiProposalOrigin/oneOf/0/additionalProperties"]},
{"run":0,"category":2,"type":[3,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/ui_proposals/field_type/map/json_schema/$defs/UiProposalOrigin/oneOf/0/properties/kind"]},
{"run":0,"category":3,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/ui_proposals/field_type/map/json_schema/$defs/UiProposalOrigin/oneOf/0/properties/turn_operation_id"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["state#/fields/ui_proposals/field_type/map/json_schema/$defs/UiProposalOrigin/oneOf/1"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",50,"schema"],"restricted":"no","targets":["state#/fields/ui_proposals/field_type/map/json_schema/$defs/UiProposalOrigin/oneOf/1/additionalProperties"]},
{"run":0,"category":2,"type":[3,1000],"secret":["no",0,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/ui_proposals/field_type/map/json_schema/$defs/UiProposalOrigin/oneOf/1/properties/kind"]},
{"run":0,"category":2,"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["state#/fields/ui_proposals/field_type/map/json_schema/$defs/UiProposalStatus"]},
{"run":0,"category":2,"type":[3,760],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/ui_proposals/field_type/map/json_schema/$defs/UiProposalStatus/oneOf/0"]},
{"run":0,"category":11,"secret":["no",0,"model"],"personal":["no",40,"model"],"restricted":"no","targets":["state#/fields/ui_proposals/field_type/map/json_schema/$defs/UiProposalStatus/oneOf/1"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["state#/fields/ui_proposals/field_type/map/json_schema/additionalProperties"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"yes","reasons":[1],"targets":["state#/fields/ui_proposals/field_type/map/json_schema/properties/action"]},
{"run":0,"category":6,"type":[12,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/ui_proposals/field_type/map/json_schema/properties/created_at"]},
{"run":0,"category":2,"secret":["unresolved",10,"contents"],"personal":["unresolved",20,"contents"],"restricted":"unresolved","targets":["state#/fields/ui_proposals/field_type/map/json_schema/properties/decision"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",80,"contents"],"restricted":"unresolved","targets":["state#/fields/ui_proposals/field_type/map/json_schema/properties/decision/anyOf/0"]},
{"run":0,"category":11,"secret":["no",0,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["state#/fields/ui_proposals/field_type/map/json_schema/properties/decision/anyOf/1"]},
{"run":0,"category":7,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/ui_proposals/field_type/map/json_schema/properties/effect_operation_id"]},
{"run":0,"category":6,"type":[12,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/ui_proposals/field_type/map/json_schema/properties/expires_at"]},
{"run":0,"category":1,"type":[10,890],"secret":["no",0,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/ui_proposals/field_type/map/json_schema/properties/impact"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",110,"contents"],"restricted":"no","targets":["state#/fields/ui_proposals/field_type/map/json_schema/properties/origin"]},
{"run":0,"category":3,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/ui_proposals/field_type/map/json_schema/properties/proposal_id"]},
{"run":0,"category":4,"type":[22,720],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/ui_proposals/field_type/map/json_schema/properties/request_operation_id"]},
{"run":0,"category":3,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/ui_proposals/field_type/map/json_schema/properties/revision"]},
{"run":0,"category":2,"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["state#/fields/ui_proposals/field_type/map/json_schema/properties/status"]}
]}"####,
    }
}
// End source-owned Jev field context.
