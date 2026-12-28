//! OSCAL Subid Registry plugin — sealed subid discovery and review metadata.
//!
//! Every D-Bus object, plugin, schema, mutation, event, and tool carries two
//! identifiers: a `uuid` (machine identity) and a `subid` (human-readable
//! operational taxonomy key). Runtime membership comes only from the sealed
//! plugin catalog; this plugin can annotate an existing subid but cannot mint
//! one.
//!
//! Compliance refs live in metadata arrays — never inside the subid string itself.

use anyhow::{Result, bail};
use op_state::{ApplyResult, Checkpoint, PluginCapabilities, StateDiff, StatePlugin};
use op_state_store::PluginSchema;
use serde::{Deserialize, Serialize};
use simd_json::OwnedValue as Value;

use super::oscal_field_classification::{ASSESS_CAPABILITY, AssessFieldsInput, FieldAssessment};
use super::oscal_subid_registry_methods::{
    ExportInput, ExportOutput, ListByCategoryInput, ListByCategoryOutput, LookupInput,
    LookupOutput, RegisterInput, RegisterOutput, ResolveInput, ResolveOutput,
};

// ── Defaults for serde ───────────────────────────────────────────────────────

fn default_version() -> u32 {
    1
}

fn default_authority_rank() -> i64 {
    100
}

// ── Examples for schemars ────────────────────────────────────────────────────

fn example_uuid() -> String {
    "a1b2c3d4-e5f6-7890-abcd-ef0123456789".to_string()
}

fn example_subid() -> String {
    "mut.service.state-sync.apply-patch@v1".to_string()
}

fn example_category() -> OscalSubidCategory {
    OscalSubidCategory::Mut
}

fn example_component_type() -> OscalComponentType {
    OscalComponentType::Service
}

fn example_subject() -> String {
    "state-sync".to_string()
}

fn example_verb() -> String {
    "apply-patch".to_string()
}

fn example_facet() -> Option<String> {
    Some("rollback".to_string())
}

fn example_version() -> u32 {
    1
}

fn example_control_source() -> Option<String> {
    Some("https://csrc.nist.gov/projects/oscal".to_string())
}

fn example_control_refs() -> Vec<String> {
    vec!["AC-1".to_string(), "CM-3".to_string()]
}

fn example_statement_refs() -> Vec<String> {
    vec!["AC-1_smt.a".to_string()]
}

fn example_actor_id() -> Option<String> {
    Some("user:jeremy".to_string())
}

fn example_capability_id() -> Option<String> {
    Some("cap:state-write".to_string())
}

fn example_source_system() -> Option<String> {
    Some("ovsdb".to_string())
}

fn example_source_locator() -> Option<String> {
    Some("unix:/var/run/openvswitch/db.sock".to_string())
}

fn example_authority_rank() -> i64 {
    1
}

fn example_dbus_path() -> Option<String> {
    Some("/opdbus/v1/plugins/wireguard".to_string())
}

fn example_service_name() -> Option<String> {
    Some(op_core::config::OPDBUS_BUS_NAME.to_string())
}

fn example_source_subid() -> Option<String> {
    Some("src.network.ovsdb.monitor@v1".to_string())
}

fn example_schema_id() -> Option<String> {
    Some("wireguard".to_string())
}

fn example_consumer_surface() -> Option<OscalConsumerSurface> {
    Some(OscalConsumerSurface::McpTool)
}

fn example_tool_name() -> Option<String> {
    Some("cognitive_memory".to_string())
}

fn example_query_scope() -> Option<String> {
    Some("/opdbus/v1/plugins/*".to_string())
}

// ── Enums ────────────────────────────────────────────────────────────────────

/// Operational category — owned by this plugin. Defined once in
/// `op-oscal-subid` (the registry's taxonomy crate, shared with op-blob and
/// op-plugin-lint without a dependency cycle) and re-exported here; serde
/// values, schema description and `x-oscal-subid` are unchanged.
pub use op_oscal_subid::OscalSubidCategory;

/// OSCAL component-type vocabulary. Reuse OSCAL nouns — do not invent new types.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, schemars::JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[schemars(extend("x-oscal-subid" = "sch.standard.oscal-subid-registry.component-type@v1"))]
pub enum OscalComponentType {
    ThisSystem,
    System,
    Interconnection,
    Software,
    Hardware,
    Service,
    Policy,
    Physical,
    ProcessProcedure,
    Plan,
    Guidance,
    Standard,
    Validation,
    /// Local noun. OSCAL has no `network` component type. Issued subids use it.
    Network,
}

/// Consumer-facing surface this artifact is rendered on.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, schemars::JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[schemars(extend("x-oscal-subid" = "sch.standard.oscal-subid-registry.consumer-surface@v1"))]
pub enum OscalConsumerSurface {
    McpTool,
    DbusMethod,
    GrpcMethod,
    UiField,
    UiPage,
    ApiEndpoint,
}

// ── Registry entry struct ────────────────────────────────────────────────────

/// Canonical shape of one OSCAL subid registry entry.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend(
    "x-oscal-subid" = "sch.standard.plugin.oscal-subid-registry.schema@v1"
))]
#[schemars(extend("x-oscal-category" = "standard"))]
pub struct OscalSubidRegistryEntry {
    /// Machine identity UUID (RFC 4122). Never replaced by subid.
    #[schemars(
        extend("readOnly" = true),
        extend("x-oscal-subid" = "obs.standard.oscal-subid-registry.uuid@v1"),
        example = example_uuid()
    )]
    pub uuid: String,

    /// Human-readable operational taxonomy key. Format: <category>.<component-type>.<subject>.<verb>\[.<facet>\]\[@vN\]. Immutable per subject.
    #[schemars(
        pattern(r"^(src|prj|sch|mut|obs|evt|exp)\.(this-system|system|interconnection|software|hardware|service|policy|physical|process-procedure|plan|guidance|standard|validation|network)\.[a-z0-9]+(?:-[a-z0-9]+)*\.[a-z0-9]+(?:-[a-z0-9]+)*(?:\.[a-z0-9]+(?:-[a-z0-9]+)*){0,2}(?:@v[1-9][0-9]*)?$"),
        extend("x-oscal-subid" = "sch.standard.oscal-subid-registry.subid@v1"),
        example = example_subid()
    )]
    pub subid: String,

    /// Operational category. Determines which additional fields are required.
    #[schemars(
        extend("x-oscal-subid" = "sch.standard.oscal-subid-registry.category@v1"),
        example = example_category()
    )]
    pub category: OscalSubidCategory,

    /// OSCAL component-type vocabulary. Reuse OSCAL nouns — do not invent new types.
    #[schemars(
        extend("x-oscal-subid" = "sch.standard.oscal-subid-registry.component-type@v1"),
        example = example_component_type()
    )]
    pub component_type: OscalComponentType,

    /// Stable noun identifying the artifact (e.g. state-sync, plugin-schema). Lowercase hyphenated.
    #[schemars(
        extend("x-oscal-subid" = "sch.standard.oscal-subid-registry.subject@v1"),
        example = example_subject()
    )]
    pub subject: String,

    /// Action performed on the subject (e.g. apply-patch, resolve, monitor). Lowercase hyphenated.
    #[schemars(
        extend("x-oscal-subid" = "sch.standard.oscal-subid-registry.verb@v1"),
        example = example_verb()
    )]
    pub verb: String,

    /// Optional additional qualifier (up to two segments). Lowercase hyphenated.
    #[schemars(
        extend("x-oscal-subid" = "sch.standard.oscal-subid-registry.facet@v1"),
        example = example_facet()
    )]
    pub facet: Option<String>,

    /// Schema version of this subid (the @vN suffix). Increment only when subject meaning changes materially.
    #[serde(default = "default_version")]
    #[schemars(
        range(min = 1),
        extend("x-oscal-subid" = "sch.standard.oscal-subid-registry.version@v1"),
        example = example_version()
    )]
    pub version: u32,

    /// URI of the OSCAL catalog or profile that provides the control baseline.
    #[schemars(
        extend("x-oscal-subid" = "sch.standard.oscal-subid-registry.control-source@v1"),
        example = example_control_source()
    )]
    pub control_source: Option<String>,

    /// OSCAL control IDs satisfied by this artifact. Compliance detail belongs here, not in the subid string.
    #[serde(default)]
    #[schemars(
        extend("x-oscal-subid" = "sch.standard.oscal-subid-registry.control-refs@v1"),
        example = example_control_refs()
    )]
    pub control_refs: Vec<String>,

    /// Optional fine-grained OSCAL statement-level references within the controls.
    #[serde(default)]
    #[schemars(
        extend("x-oscal-subid" = "sch.standard.oscal-subid-registry.statement-refs@v1"),
        example = example_statement_refs()
    )]
    pub statement_refs: Vec<String>,

    /// Required for mut.* entries. Identity of the actor that performed the mutation.
    #[schemars(
        extend("x-oscal-subid" = "mut.standard.oscal-subid-registry.actor-id@v1"),
        example = example_actor_id()
    )]
    pub actor_id: Option<String>,

    /// Required for mut.* entries. Capability that authorized the mutation.
    #[schemars(
        extend("x-oscal-subid" = "mut.standard.oscal-subid-registry.capability-id@v1"),
        example = example_capability_id()
    )]
    pub capability_id: Option<String>,

    /// Required for mut.* entries. Deduplication key for the mutation operation.
    #[schemars(
        extend("x-oscal-subid" = "mut.standard.oscal-subid-registry.idempotency-key@v1")
    )]
    pub idempotency_key: Option<String>,

    /// Required for evt.* entries. Unique identifier for this event in the audit chain.
    #[schemars(
        extend("readOnly" = true),
        extend("x-oscal-subid" = "evt.standard.oscal-subid-registry.event-id@v1")
    )]
    pub event_id: Option<String>,

    /// Required for evt.* entries. Content hash of the event for chain verification.
    #[schemars(
        extend("readOnly" = true),
        extend("x-oscal-subid" = "evt.standard.oscal-subid-registry.event-hash@v1")
    )]
    pub event_hash: Option<String>,

    /// Required for evt.* entries. Tags whose immutability is affected by this event.
    #[serde(default)]
    #[schemars(
        extend("readOnly" = true),
        extend("x-oscal-subid" = "evt.standard.oscal-subid-registry.tags-touched@v1")
    )]
    pub tags_touched: Vec<String>,

    /// Optional for evt.* entries. Merkle proof root for chain verification.
    #[schemars(
        extend("readOnly" = true),
        extend("x-oscal-subid" = "evt.standard.oscal-subid-registry.proof-root@v1")
    )]
    pub proof_root: Option<String>,

    /// Required for src.* entries. Name of the authoritative source system.
    #[schemars(
        extend("x-oscal-subid" = "src.standard.oscal-subid-registry.source-system@v1"),
        example = example_source_system()
    )]
    pub source_system: Option<String>,

    /// Required for src.* entries. Socket path, URL, or address of the source.
    #[schemars(
        extend("x-oscal-subid" = "src.standard.oscal-subid-registry.source-locator@v1"),
        example = example_source_locator()
    )]
    pub source_locator: Option<String>,

    /// Optional for src.* entries. Precedence when multiple sources provide the same subject (lower = higher authority).
    #[serde(default = "default_authority_rank")]
    #[schemars(
        extend("x-oscal-subid" = "src.standard.oscal-subid-registry.authority-rank@v1"),
        example = example_authority_rank()
    )]
    pub authority_rank: i64,

    /// Required for prj.* entries. D-Bus object path of the projected artifact.
    #[schemars(
        extend("x-oscal-subid" = "prj.standard.oscal-subid-registry.dbus-path@v1"),
        example = example_dbus_path()
    )]
    pub dbus_path: Option<String>,

    /// Required for prj.* entries. D-Bus service name hosting the object.
    #[schemars(
        extend("x-oscal-subid" = "prj.standard.oscal-subid-registry.service-name@v1"),
        example = example_service_name()
    )]
    pub service_name: Option<String>,

    /// Optional for prj.* entries. Subid of the src.* record this projection was derived from.
    #[schemars(
        extend("x-oscal-subid" = "prj.standard.oscal-subid-registry.source-subid@v1"),
        example = example_source_subid()
    )]
    pub source_subid: Option<String>,

    /// Required for sch.* entries. Canonical name of the schema.
    #[schemars(
        extend("x-oscal-subid" = "sch.standard.oscal-subid-registry.schema-id@v1"),
        example = example_schema_id()
    )]
    pub schema_id: Option<String>,

    /// Required for sch.* entries. Content hash of the schema at this version.
    #[schemars(
        extend("readOnly" = true),
        extend("x-oscal-subid" = "sch.standard.oscal-subid-registry.schema-hash@v1")
    )]
    pub schema_hash: Option<String>,

    /// Required for exp.* entries. The consumer-facing surface this artifact is rendered on.
    #[schemars(
        extend("x-oscal-subid" = "exp.standard.oscal-subid-registry.consumer-surface@v1"),
        example = example_consumer_surface()
    )]
    pub consumer_surface: Option<OscalConsumerSurface>,

    /// Required for exp.mcp-tool entries. The MCP tool name as registered.
    #[schemars(
        extend("x-oscal-subid" = "exp.standard.oscal-subid-registry.tool-name@v1"),
        example = example_tool_name()
    )]
    pub tool_name: Option<String>,

    /// Required for obs.* entries. D-Bus path pattern or scope expression for this observation.
    #[schemars(
        extend("x-oscal-subid" = "obs.standard.oscal-subid-registry.query-scope@v1"),
        example = example_query_scope()
    )]
    pub query_scope: Option<String>,
}

/// Derived `oscal_subid_registry` schema from the typed struct.
pub(crate) fn oscal_subid_registry_schema() -> PluginSchema {
    let root = serde_json::to_value(schemars::schema_for!(OscalSubidRegistryEntry))
        .expect("schemars schema serializes to JSON");
    let mut schema = super::schemars_adapter::plugin_schema_from_json(
        "oscal_subid_registry",
        "2.1.0",
        "Manifest-pinned OSCAL discovery and bounded field-classification assessment. Missing reviewed field authority is unavailable; assessments never grant disclosure or replace public-state policy.",
        &root,
    );

    // Add methods
    use super::plugin_scaffold_helpers::method_decl_from_schemars_with_output;
    use op_state_store::SideEffect;

    schema.methods.insert(
        "register".to_string(),
        method_decl_from_schemars_with_output::<RegisterInput, RegisterOutput>(
            "register",
            SideEffect::Mutation,
            false,
            "oscal.invoke",
            "mut.standard.oscal.subid.register@v2",
        ),
    );
    schema.methods.insert(
        "lookup".to_string(),
        method_decl_from_schemars_with_output::<LookupInput, LookupOutput>(
            "lookup",
            SideEffect::Read,
            true,
            "oscal.read",
            "obs.standard.oscal.subid.lookup@v2",
        ),
    );
    schema.methods.insert(
        "list_by_category".to_string(),
        method_decl_from_schemars_with_output::<ListByCategoryInput, ListByCategoryOutput>(
            "list_by_category",
            SideEffect::Read,
            true,
            "oscal.read",
            "obs.standard.oscal.category.list@v2",
        ),
    );
    schema.methods.insert(
        "resolve".to_string(),
        method_decl_from_schemars_with_output::<ResolveInput, ResolveOutput>(
            "resolve",
            SideEffect::Read,
            true,
            "oscal.read",
            "obs.standard.oscal.subid.resolve@v2",
        ),
    );
    schema.methods.insert(
        "export".to_string(),
        method_decl_from_schemars_with_output::<ExportInput, ExportOutput>(
            "export",
            SideEffect::Read,
            true,
            "oscal.read",
            "obs.standard.oscal.export@v2",
        ),
    );

    schema.methods.insert(
        "assess_fields".to_string(),
        method_decl_from_schemars_with_output::<AssessFieldsInput, FieldAssessment>(
            "assess_fields",
            SideEffect::Read,
            true,
            ASSESS_CAPABILITY,
            "obs.standard.oscal.fields.assess@v1",
        ),
    );
    schema.capabilities.insert(
        ASSESS_CAPABILITY.to_string(),
        op_state_store::CapabilityDecl {
            id: ASSESS_CAPABILITY.to_string(),
            description: "Assess exact sealed field roots using the current reviewed OSCAL authority. Returns schema selectors and protection evidence, never runtime values or a disclosure permit.".to_string(),
        },
    );

    schema.capabilities.insert(
        "oscal.invoke".to_string(),
        op_state_store::CapabilityDecl {
            id: "oscal.invoke".to_string(),
            description: "Grants: register.".to_string(),
        },
    );
    schema.capabilities.insert(
        "oscal.read".to_string(),
        op_state_store::CapabilityDecl {
            id: "oscal.read".to_string(),
            description: "Grants: lookup, list_by_category, resolve, export.".to_string(),
        },
    );

    schema
}

pub struct OscalSubidRegistryPlugin;

impl Default for OscalSubidRegistryPlugin {
    fn default() -> Self {
        Self::new()
    }
}

impl OscalSubidRegistryPlugin {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait::async_trait]
impl StatePlugin for OscalSubidRegistryPlugin {
    fn name(&self) -> &str {
        "oscal_subid_registry"
    }

    fn version(&self) -> &str {
        "2.1.0"
    }

    fn is_available(&self) -> bool {
        true
    }

    fn schema(&self) -> Option<op_state_store::PluginSchema> {
        Some(oscal_subid_registry_schema().subsidiary(|capability| {
            matches!(
                capability,
                "cap.standard.oscal.field-classification.read@v1" | "oscal.read"
            )
        }))
    }

    async fn calculate_diff(&self, _current: &Value, _desired: &Value) -> Result<StateDiff> {
        bail!("oscal_subid_registry is method-driven; state diff is unsupported")
    }

    async fn apply_state(&self, _diff: &StateDiff) -> Result<ApplyResult> {
        bail!("oscal_subid_registry is method-driven; state apply is unsupported")
    }

    async fn verify_state(&self, _desired: &Value) -> Result<bool> {
        bail!("oscal_subid_registry is method-driven; state verification is unsupported")
    }

    async fn create_checkpoint(&self) -> Result<Checkpoint> {
        bail!("oscal_subid_registry does not support checkpoints")
    }

    async fn rollback(&self, _checkpoint: &Checkpoint) -> Result<()> {
        bail!("oscal_subid_registry does not support rollback")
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

// Self-registration: the plugin registry discovers this via inventory
// (single source of the catalog; no central dispatch list).
inventory::submit! {
    crate::default_registry::PluginReg::new("oscal_subid_registry", |_ctx| std::sync::Arc::new(OscalSubidRegistryPlugin::new()))
}

#[cfg(test)]
mod method_contract_tests {
    use super::*;

    #[test]
    fn retained_methods_have_typed_v2_contracts() {
        let schema = oscal_subid_registry_schema();
        assert_eq!(schema.version, "2.1.0");
        assert_eq!(schema.methods.len(), 6);
        for (name, capability) in [
            ("register", "oscal.invoke"),
            ("lookup", "oscal.read"),
            ("list_by_category", "oscal.read"),
            ("resolve", "oscal.read"),
            ("export", "oscal.read"),
        ] {
            let method = &schema.methods[name];
            assert_eq!(method.name, name);
            assert_eq!(method.required_capability.as_deref(), Some(capability));
            assert!(method.subid.ends_with("@v2"));
            let args = serde_json::to_value(&method.args).unwrap();
            assert_eq!(args["type"], "object");
            assert_ne!(args["properties"], serde_json::json!({}));
            assert!(method.returns.is_some());
        }
        let assessment = &schema.methods["assess_fields"];
        assert_eq!(
            assessment.required_capability.as_deref(),
            Some(ASSESS_CAPABILITY)
        );
        assert_eq!(assessment.side_effect, op_state_store::SideEffect::Read);
        assert!(assessment.returns.is_some());
        assert!(schema.validate_capability_closure().ok());
        let guarantees = OscalSubidRegistryPlugin.capabilities();
        assert!(!guarantees.supports_checkpoints);
        assert!(!guarantees.supports_rollback);
        assert!(!guarantees.supports_verification);
    }
}

// Source-owned Jev field context. Candidate classifications require review.
inventory::submit! {
    op_blob::field_context::PluginFieldContexts {
        plugin_id: "oscal_subid_registry",
        contract_sha256: "98a38149437f2fe6092db60438cf31984e10d34607235757400fc7f8b840d8db",
        annotations_json: r####"{"version":2,"runs":[{"model":"jev-1.16.0","questions_sha256":"0a5160d4589820c736adc0a1d03bdc002aac6628ec8160ae26670c6a4ffa90a4","date":"2026-12-28","skill_sha256":"7bba543a60357ea15cb2d89d3033e8476955303d9a85ef75a7d6034a37c8d1e0"}],"categories":["identifiers_references","enumerations_sets_choice","quantities","compliance_privacy_grc","coding_vcs_software_architecture","text_markup_structured_content","security_secrets_cryptography","ai_search_analytics","observability_audit_governance","workflow_distributed_systems_orchestration","networking_infrastructure_systems"],"types":["plugin_ref","enum","digest","cursor","limit","control_id","version","method_ref","schema_ref","name","count","actor_ref","priority","capability_ref","uri","ipc_interface","chain_link","uuid","idempotency_key","service_ref","record_ref","taxonomy_node","slug","tag_list"],"restricted_reasons":["personal"],"labels":[
{"run":0,"secret":["no",70,"contents"],"personal":["no",60,"contents"],"restricted":"no","targets":["method_input:assess_fields#/methods/assess_fields/args"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_input:assess_fields#/methods/assess_fields/args/additionalProperties"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:assess_fields#/methods/assess_fields/args/properties/plugin_id"]},
{"run":0,"secret":["no",60,"contents"],"personal":["no",60,"contents"],"restricted":"no","targets":["method_input:export#/methods/export/args"]},
{"run":0,"category":1,"type":[1,980],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:export#/methods/export/args/$defs/OscalSubidCategory","method_input:list_by_category#/methods/list_by_category/args/$defs/OscalSubidCategory"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_input:export#/methods/export/args/additionalProperties"]},
{"run":0,"category":0,"type":[2,950],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:export#/methods/export/args/properties/catalog_hash"]},
{"run":0,"category":1,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:export#/methods/export/args/properties/category"]},
{"run":0,"category":1,"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_input:export#/methods/export/args/properties/category/anyOf/0"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_input:export#/methods/export/args/properties/category/anyOf/1"]},
{"run":0,"category":0,"type":[3,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:export#/methods/export/args/properties/cursor"]},
{"run":0,"category":2,"type":[4,750],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:export#/methods/export/args/properties/limit"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:export#/methods/export/args/properties/plugin_id"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_input:list_by_category#/methods/list_by_category/args"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_input:list_by_category#/methods/list_by_category/args/additionalProperties"]},
{"run":0,"category":0,"type":[2,970],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:list_by_category#/methods/list_by_category/args/properties/catalog_hash"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:list_by_category#/methods/list_by_category/args/properties/category"]},
{"run":0,"category":0,"type":[3,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:list_by_category#/methods/list_by_category/args/properties/cursor"]},
{"run":0,"category":2,"type":[4,760],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:list_by_category#/methods/list_by_category/args/properties/limit"]},
{"run":0,"secret":["unresolved",50,"contents"],"personal":["unresolved",50,"contents"],"restricted":"unresolved","targets":["method_input:lookup#/methods/lookup/args"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_input:lookup#/methods/lookup/args/additionalProperties"]},
{"run":0,"category":0,"secret":["no",20,"model"],"personal":["no",230,"model"],"restricted":"unresolved","targets":["method_input:lookup#/methods/lookup/args/properties/subid"]},
{"run":0,"secret":["no",120,"contents"],"personal":["no",80,"contents"],"restricted":"no","targets":["method_input:register#/methods/register/args"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_input:register#/methods/register/args/additionalProperties"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:register#/methods/register/args/properties/control_refs"]},
{"run":0,"category":3,"type":[5,990],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:register#/methods/register/args/properties/control_refs/items"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:register#/methods/register/args/properties/control_source"]},
{"run":0,"category":0,"type":[6,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:register#/methods/register/args/properties/expected_revision"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_input:register#/methods/register/args/properties/statement_refs"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_input:register#/methods/register/args/properties/statement_refs/items"]},
{"run":0,"category":0,"secret":["no",20,"model"],"personal":["no",60,"model"],"restricted":"no","targets":["method_input:register#/methods/register/args/properties/subid"]},
{"run":0,"secret":["no",50,"contents"],"personal":["no",50,"contents"],"restricted":"no","targets":["method_input:resolve#/methods/resolve/args"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_input:resolve#/methods/resolve/args/additionalProperties"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:resolve#/methods/resolve/args/properties/plugin_id"]},
{"run":0,"category":4,"type":[7,850],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:resolve#/methods/resolve/args/properties/schema_method_key"]},
{"run":0,"secret":["unresolved",60,"contents"],"personal":["unresolved",40,"contents"],"restricted":"unresolved","targets":["method_result:assess_fields#/methods/assess_fields/returns"]},
{"run":0,"category":2,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/AssessmentLimit"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",120,"contents"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/FieldAuthority"]},
{"run":0,"secret":["no",40,"contents"],"personal":["no",170,"contents"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/FieldAuthority/oneOf/0"]},
{"run":0,"secret":["no",50,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/FieldAuthority/oneOf/0/additionalProperties"]},
{"run":0,"category":3,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/FieldAuthority/oneOf/0/properties/status"]},
{"run":0,"secret":["no",40,"contents"],"personal":["no",110,"contents"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/FieldAuthority/oneOf/1"]},
{"run":0,"secret":["no",40,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/FieldAuthority/oneOf/1/additionalProperties"]},
{"run":0,"category":0,"type":[6,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/FieldAuthority/oneOf/1/properties/document_revision"]},
{"run":0,"category":0,"type":[6,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/FieldAuthority/oneOf/1/properties/rule_revision"]},
{"run":0,"category":1,"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/FieldAuthority/oneOf/1/properties/status"]},
{"run":0,"category":0,"type":[6,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/FieldAuthority/oneOf/1/properties/vocabulary_revision"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/FieldFinding"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/FieldFinding/additionalProperties"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/FieldFinding/properties/branch_chain"]},
{"run":0,"category":3,"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/FieldFinding/properties/branch_chain/items"]},
{"run":0,"category":1,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/FieldFinding/properties/opaque_interior"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/FieldFinding/properties/protection_floor"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/FieldFinding/properties/reference_chain"]},
{"run":0,"category":3,"secret":["no",20,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/FieldFinding/properties/reference_chain/items"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/FieldFinding/properties/resolution"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/FieldFinding/properties/root"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/FieldFinding/properties/rules"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/FieldFinding/properties/rules/items"]},
{"run":0,"category":4,"type":[8,990],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/FieldFinding/properties/schema_pointer"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/FieldFinding/properties/selector"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/FieldFinding/properties/selector/items"]},
{"run":0,"category":5,"secret":["no",20,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/FieldResolution"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/FieldRoot"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",80,"contents"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/FieldRoot/oneOf/0"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/FieldRoot/oneOf/0/additionalProperties"]},
{"run":0,"category":1,"type":[1,990],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/FieldRoot/oneOf/0/properties/kind"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",90,"contents"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/FieldRoot/oneOf/1"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/FieldRoot/oneOf/1/additionalProperties"]},
{"run":0,"category":1,"type":[1,980],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/FieldRoot/oneOf/1/properties/kind"]},
{"run":0,"category":4,"type":[7,980],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/FieldRoot/oneOf/1/properties/method_key"]},
{"run":0,"secret":["no",50,"contents"],"personal":["no",110,"contents"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/FieldRoot/oneOf/2"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/FieldRoot/oneOf/2/additionalProperties"]},
{"run":0,"category":1,"type":[1,980],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/FieldRoot/oneOf/2/properties/kind"]},
{"run":0,"category":4,"type":[7,970],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/FieldRoot/oneOf/2/properties/method_key"]},
{"run":0,"secret":["no",40,"contents"],"personal":["no",120,"contents"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/FieldRoot/oneOf/3"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/FieldRoot/oneOf/3/additionalProperties"]},
{"run":0,"category":1,"type":[1,980],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/FieldRoot/oneOf/3/properties/kind"]},
{"run":0,"category":0,"type":[9,750],"secret":["no",20,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/FieldRoot/oneOf/3/properties/signal_name"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",70,"contents"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/FieldRoot/oneOf/4"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/FieldRoot/oneOf/4/additionalProperties"]},
{"run":0,"category":1,"type":[1,990],"secret":["no",10,"model"],"personal":["no",40,"model"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/FieldRoot/oneOf/4/properties/kind"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",20,"contents"],"restricted":"unresolved","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/FieldRuleIssue"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/FieldRuleIssue/additionalProperties"]},
{"run":0,"category":1,"type":[1,1000],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/FieldRuleIssue/properties/kind"]},
{"run":0,"category":0,"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/FieldRuleIssue/properties/rule_id"]},
{"run":0,"category":0,"type":[6,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/FieldRuleIssue/properties/rule_revision"]},
{"run":0,"category":1,"type":[1,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/FieldRuleIssueKind"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",50,"contents"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/FieldSource"]},
{"run":0,"secret":["no",40,"contents"],"personal":["no",70,"contents"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/FieldSource/oneOf/0"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/FieldSource/oneOf/0/additionalProperties"]},
{"run":0,"category":0,"type":[2,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/FieldSource/oneOf/0/properties/candidate_digest"]},
{"run":0,"category":1,"type":[1,990],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/FieldSource/oneOf/0/properties/kind"]},
{"run":0,"category":0,"type":[2,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/FieldSource/oneOf/0/properties/producer_digest"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",60,"model"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/FieldSource/oneOf/0/properties/producer_id"]},
{"run":0,"secret":["no",40,"contents"],"personal":["no",80,"contents"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/FieldSource/oneOf/1"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/FieldSource/oneOf/1/additionalProperties"]},
{"run":0,"category":0,"type":[2,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/FieldSource/oneOf/1/properties/catalog_hash"]},
{"run":0,"category":1,"type":[1,990],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/FieldSource/oneOf/1/properties/kind"]},
{"run":0,"category":0,"type":[2,990],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/FieldSource/oneOf/1/properties/schema_hash"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/FieldSourcePin"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/FieldSourcePin/additionalProperties"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/FieldSourcePin/properties/plugin_id"]},
{"run":0,"category":0,"type":[6,990],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/FieldSourcePin/properties/schema_version"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/FieldSourcePin/properties/source"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/PayloadStep"]},
{"run":0,"secret":["no",40,"contents"],"personal":["no",60,"contents"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/PayloadStep/oneOf/0"]},
{"run":0,"secret":["no",40,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/PayloadStep/oneOf/0/additionalProperties"]},
{"run":0,"category":1,"type":[1,990],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/PayloadStep/oneOf/0/properties/kind"]},
{"run":0,"category":0,"type":[9,950],"secret":["no",10,"model"],"personal":["no",40,"model"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/PayloadStep/oneOf/0/properties/name"]},
{"run":0,"secret":["no",40,"contents"],"personal":["no",80,"contents"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/PayloadStep/oneOf/1"]},
{"run":0,"secret":["no",40,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/PayloadStep/oneOf/1/additionalProperties"]},
{"run":0,"category":1,"type":[1,990],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/PayloadStep/oneOf/1/properties/kind"]},
{"run":0,"secret":["no",40,"contents"],"personal":["no",90,"contents"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/PayloadStep/oneOf/2"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/PayloadStep/oneOf/2/additionalProperties"]},
{"run":0,"category":1,"type":[1,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/PayloadStep/oneOf/2/properties/kind"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",80,"contents"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/PayloadStep/oneOf/3"]},
{"run":0,"secret":["no",50,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/PayloadStep/oneOf/3/additionalProperties"]},
{"run":0,"category":1,"type":[1,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/PayloadStep/oneOf/3/properties/kind"]},
{"run":0,"category":6,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/ProtectionFloor"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/RuleEvidence"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/RuleEvidence/additionalProperties"]},
{"run":0,"category":3,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/RuleEvidence/properties/class_id"]},
{"run":0,"category":0,"type":[6,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/RuleEvidence/properties/class_revision"]},
{"run":0,"category":3,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/RuleEvidence/properties/rule_id"]},
{"run":0,"category":0,"type":[6,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/$defs/RuleEvidence/properties/rule_revision"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/additionalProperties"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",80,"contents"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/properties/authority"]},
{"run":0,"category":1,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/properties/boundary_coverage_complete"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/properties/findings"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/properties/findings/items"]},
{"run":0,"category":6,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/properties/grants_disclosure"]},
{"run":0,"category":1,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/properties/interior_inspection_complete"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/properties/limits_hit"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/properties/limits_hit/items"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/properties/roots"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/properties/roots/items"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:assess_fields#/methods/assess_fields/returns/properties/rule_issues"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:assess_fields#/methods/assess_fields/returns/properties/rule_issues/items"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/properties/source"]},
{"run":0,"category":1,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/properties/source_preservation_verified"]},
{"run":0,"category":1,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:assess_fields#/methods/assess_fields/returns/properties/traversal_complete"]},
{"run":0,"secret":["no",40,"contents"],"personal":["no",60,"contents"],"restricted":"no","targets":["method_result:export#/methods/export/returns"]},
{"run":0,"category":1,"type":[1,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:export#/methods/export/returns/$defs/BindingKind","method_result:list_by_category#/methods/list_by_category/returns/$defs/BindingKind","method_result:lookup#/methods/lookup/returns/$defs/BindingKind","method_result:resolve#/methods/resolve/returns/$defs/BindingKind"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_result:export#/methods/export/returns/$defs/PublicComplianceAnnotation","method_result:list_by_category#/methods/list_by_category/returns/$defs/PublicComplianceAnnotation","method_result:lookup#/methods/lookup/returns/$defs/PublicComplianceAnnotation"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",50,"schema"],"restricted":"no","targets":["method_result:export#/methods/export/returns/$defs/PublicComplianceAnnotation/additionalProperties","method_result:list_by_category#/methods/list_by_category/returns/$defs/PublicComplianceAnnotation/additionalProperties","method_result:lookup#/methods/lookup/returns/$defs/PublicComplianceAnnotation/additionalProperties"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:export#/methods/export/returns/$defs/PublicComplianceAnnotation/properties/control_refs","method_result:list_by_category#/methods/list_by_category/returns/$defs/PublicComplianceAnnotation/properties/control_refs","method_result:lookup#/methods/lookup/returns/$defs/PublicComplianceAnnotation/properties/control_refs"]},
{"run":0,"category":3,"type":[5,990],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:export#/methods/export/returns/$defs/PublicComplianceAnnotation/properties/control_refs/items","method_result:list_by_category#/methods/list_by_category/returns/$defs/PublicComplianceAnnotation/properties/control_refs/items","method_result:lookup#/methods/lookup/returns/$defs/PublicComplianceAnnotation/properties/control_refs/items"]},
{"run":0,"category":3,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:export#/methods/export/returns/$defs/PublicComplianceAnnotation/properties/control_source","method_result:list_by_category#/methods/list_by_category/returns/$defs/PublicComplianceAnnotation/properties/control_source","method_result:lookup#/methods/lookup/returns/$defs/PublicComplianceAnnotation/properties/control_source"]},
{"run":0,"category":0,"type":[6,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:export#/methods/export/returns/$defs/PublicComplianceAnnotation/properties/revision","method_result:list_by_category#/methods/list_by_category/returns/$defs/PublicComplianceAnnotation/properties/revision","method_result:lookup#/methods/lookup/returns/$defs/PublicComplianceAnnotation/properties/revision"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:export#/methods/export/returns/$defs/PublicComplianceAnnotation/properties/statement_refs","method_result:list_by_category#/methods/list_by_category/returns/$defs/PublicComplianceAnnotation/properties/statement_refs","method_result:lookup#/methods/lookup/returns/$defs/PublicComplianceAnnotation/properties/statement_refs"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:export#/methods/export/returns/$defs/PublicComplianceAnnotation/properties/statement_refs/items","method_result:list_by_category#/methods/list_by_category/returns/$defs/PublicComplianceAnnotation/properties/statement_refs/items","method_result:lookup#/methods/lookup/returns/$defs/PublicComplianceAnnotation/properties/statement_refs/items"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_result:export#/methods/export/returns/$defs/RegistryEntry","method_result:list_by_category#/methods/list_by_category/returns/$defs/RegistryEntry","method_result:lookup#/methods/lookup/returns/$defs/RegistryEntry"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_result:export#/methods/export/returns/$defs/RegistryEntry/additionalProperties","method_result:list_by_category#/methods/list_by_category/returns/$defs/RegistryEntry/additionalProperties","method_result:lookup#/methods/lookup/returns/$defs/RegistryEntry/additionalProperties"]},
{"run":0,"category":5,"secret":["no",20,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_result:export#/methods/export/returns/$defs/RegistryEntry/properties/annotation","method_result:list_by_category#/methods/list_by_category/returns/$defs/RegistryEntry/properties/annotation","method_result:lookup#/methods/lookup/returns/$defs/RegistryEntry/properties/annotation"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",70,"contents"],"restricted":"no","targets":["method_result:export#/methods/export/returns/$defs/RegistryEntry/properties/annotation/anyOf/0","method_result:list_by_category#/methods/list_by_category/returns/$defs/RegistryEntry/properties/annotation/anyOf/0","method_result:lookup#/methods/lookup/returns/$defs/RegistryEntry/properties/annotation/anyOf/0"]},
{"run":0,"category":7,"secret":["no",10,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_result:export#/methods/export/returns/$defs/RegistryEntry/properties/annotation/anyOf/1","method_result:list_by_category#/methods/list_by_category/returns/$defs/RegistryEntry/properties/annotation/anyOf/1","method_result:lookup#/methods/lookup/returns/$defs/RegistryEntry/properties/annotation/anyOf/1"]},
{"run":0,"secret":["no",50,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_result:export#/methods/export/returns/$defs/RegistryEntry/properties/bindings","method_result:list_by_category#/methods/list_by_category/returns/$defs/RegistryEntry/properties/bindings","method_result:lookup#/methods/lookup/returns/$defs/RegistryEntry/properties/bindings"]},
{"run":0,"secret":["no",40,"contents"],"personal":["no",80,"contents"],"restricted":"no","targets":["method_result:export#/methods/export/returns/$defs/RegistryEntry/properties/bindings/items","method_result:list_by_category#/methods/list_by_category/returns/$defs/RegistryEntry/properties/bindings/items","method_result:lookup#/methods/lookup/returns/$defs/RegistryEntry/properties/bindings/items"]},
{"run":0,"category":1,"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:export#/methods/export/returns/$defs/RegistryEntry/properties/category","method_result:list_by_category#/methods/list_by_category/returns/$defs/RegistryEntry/properties/category","method_result:lookup#/methods/lookup/returns/$defs/RegistryEntry/properties/category"]},
{"run":0,"category":1,"type":[1,990],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:export#/methods/export/returns/$defs/RegistryEntry/properties/component_type","method_result:list_by_category#/methods/list_by_category/returns/$defs/RegistryEntry/properties/component_type","method_result:lookup#/methods/lookup/returns/$defs/RegistryEntry/properties/component_type"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:export#/methods/export/returns/$defs/RegistryEntry/properties/facets","method_result:list_by_category#/methods/list_by_category/returns/$defs/RegistryEntry/properties/facets","method_result:lookup#/methods/lookup/returns/$defs/RegistryEntry/properties/facets"]},
{"run":0,"category":0,"secret":["no",20,"model"],"personal":["no",60,"model"],"restricted":"no","targets":["method_result:export#/methods/export/returns/$defs/RegistryEntry/properties/facets/items","method_result:list_by_category#/methods/list_by_category/returns/$defs/RegistryEntry/properties/facets/items","method_result:lookup#/methods/lookup/returns/$defs/RegistryEntry/properties/facets/items"]},
{"run":0,"category":3,"secret":["no",10,"model"],"personal":["no",40,"model"],"restricted":"no","targets":["method_result:export#/methods/export/returns/$defs/RegistryEntry/properties/subid","method_result:list_by_category#/methods/list_by_category/returns/$defs/RegistryEntry/properties/subid","method_result:lookup#/methods/lookup/returns/$defs/RegistryEntry/properties/subid"]},
{"run":0,"category":0,"secret":["no",20,"model"],"personal":["no",110,"model"],"restricted":"no","targets":["method_result:export#/methods/export/returns/$defs/RegistryEntry/properties/subject","method_result:list_by_category#/methods/list_by_category/returns/$defs/RegistryEntry/properties/subject","method_result:lookup#/methods/lookup/returns/$defs/RegistryEntry/properties/subject"]},
{"run":0,"category":1,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:export#/methods/export/returns/$defs/RegistryEntry/properties/verb","method_result:list_by_category#/methods/list_by_category/returns/$defs/RegistryEntry/properties/verb","method_result:lookup#/methods/lookup/returns/$defs/RegistryEntry/properties/verb"]},
{"run":0,"category":0,"type":[6,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:export#/methods/export/returns/$defs/RegistryEntry/properties/version","method_result:list_by_category#/methods/list_by_category/returns/$defs/RegistryEntry/properties/version","method_result:lookup#/methods/lookup/returns/$defs/RegistryEntry/properties/version"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",50,"contents"],"restricted":"no","targets":["method_result:export#/methods/export/returns/$defs/SubidBinding","method_result:list_by_category#/methods/list_by_category/returns/$defs/SubidBinding","method_result:lookup#/methods/lookup/returns/$defs/SubidBinding","method_result:resolve#/methods/resolve/returns/$defs/SubidBinding"]},
{"run":0,"secret":["no",40,"schema"],"personal":["no",50,"schema"],"restricted":"no","targets":["method_result:export#/methods/export/returns/$defs/SubidBinding/additionalProperties","method_result:list_by_category#/methods/list_by_category/returns/$defs/SubidBinding/additionalProperties","method_result:lookup#/methods/lookup/returns/$defs/SubidBinding/additionalProperties","method_result:resolve#/methods/resolve/returns/$defs/SubidBinding/additionalProperties"]},
{"run":0,"category":1,"type":[1,1000],"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:export#/methods/export/returns/$defs/SubidBinding/properties/kind","method_result:list_by_category#/methods/list_by_category/returns/$defs/SubidBinding/properties/kind","method_result:lookup#/methods/lookup/returns/$defs/SubidBinding/properties/kind","method_result:resolve#/methods/resolve/returns/$defs/SubidBinding/properties/kind"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:export#/methods/export/returns/$defs/SubidBinding/properties/plugin_id","method_result:list_by_category#/methods/list_by_category/returns/$defs/SubidBinding/properties/plugin_id","method_result:lookup#/methods/lookup/returns/$defs/SubidBinding/properties/plugin_id","method_result:resolve#/methods/resolve/returns/$defs/SubidBinding/properties/plugin_id"]},
{"run":0,"category":0,"type":[2,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:export#/methods/export/returns/$defs/SubidBinding/properties/schema_hash","method_result:list_by_category#/methods/list_by_category/returns/$defs/SubidBinding/properties/schema_hash","method_result:lookup#/methods/lookup/returns/$defs/SubidBinding/properties/schema_hash","method_result:resolve#/methods/resolve/returns/$defs/SubidBinding/properties/schema_hash"]},
{"run":0,"category":4,"type":[8,950],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:export#/methods/export/returns/$defs/SubidBinding/properties/schema_key","method_result:list_by_category#/methods/list_by_category/returns/$defs/SubidBinding/properties/schema_key","method_result:lookup#/methods/lookup/returns/$defs/SubidBinding/properties/schema_key","method_result:resolve#/methods/resolve/returns/$defs/SubidBinding/properties/schema_key"]},
{"run":0,"category":0,"type":[6,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:export#/methods/export/returns/$defs/SubidBinding/properties/schema_version","method_result:list_by_category#/methods/list_by_category/returns/$defs/SubidBinding/properties/schema_version","method_result:lookup#/methods/lookup/returns/$defs/SubidBinding/properties/schema_version","method_result:resolve#/methods/resolve/returns/$defs/SubidBinding/properties/schema_version"]},
{"run":0,"category":4,"type":[7,950],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:export#/methods/export/returns/$defs/SubidBinding/properties/transport_name","method_result:list_by_category#/methods/list_by_category/returns/$defs/SubidBinding/properties/transport_name","method_result:lookup#/methods/lookup/returns/$defs/SubidBinding/properties/transport_name","method_result:resolve#/methods/resolve/returns/$defs/SubidBinding/properties/transport_name"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:export#/methods/export/returns/additionalProperties"]},
{"run":0,"category":0,"type":[2,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:export#/methods/export/returns/properties/catalog_hash"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_result:export#/methods/export/returns/properties/entries"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",50,"contents"],"restricted":"no","targets":["method_result:export#/methods/export/returns/properties/entries/items"]},
{"run":0,"category":0,"type":[3,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:export#/methods/export/returns/properties/next_cursor"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:list_by_category#/methods/list_by_category/returns"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:list_by_category#/methods/list_by_category/returns/additionalProperties"]},
{"run":0,"category":0,"type":[2,990],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:list_by_category#/methods/list_by_category/returns/properties/catalog_hash"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:list_by_category#/methods/list_by_category/returns/properties/entries"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:list_by_category#/methods/list_by_category/returns/properties/entries/items"]},
{"run":0,"category":0,"type":[3,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:list_by_category#/methods/list_by_category/returns/properties/next_cursor"]},
{"run":0,"secret":["no",50,"contents"],"personal":["no",60,"contents"],"restricted":"no","targets":["method_result:lookup#/methods/lookup/returns"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_result:lookup#/methods/lookup/returns/additionalProperties"]},
{"run":0,"category":0,"type":[2,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:lookup#/methods/lookup/returns/properties/catalog_hash"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_result:lookup#/methods/lookup/returns/properties/entry"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",60,"contents"],"restricted":"no","targets":["method_result:lookup#/methods/lookup/returns/properties/entry/anyOf/0"]},
{"run":0,"category":1,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:lookup#/methods/lookup/returns/properties/entry/anyOf/1"]},
{"run":0,"secret":["no",80,"contents"],"personal":["no",50,"contents"],"restricted":"no","targets":["method_result:register#/methods/register/returns"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_result:register#/methods/register/returns/additionalProperties"]},
{"run":0,"category":0,"type":[6,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:register#/methods/register/returns/properties/annotation_revision"]},
{"run":0,"category":2,"type":[10,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:register#/methods/register/returns/properties/binding_count"]},
{"run":0,"category":0,"type":[2,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:register#/methods/register/returns/properties/catalog_hash"]},
{"run":0,"category":0,"secret":["no",20,"model"],"personal":["no",40,"model"],"restricted":"no","targets":["method_result:register#/methods/register/returns/properties/subid"]},
{"run":0,"secret":["no",60,"contents"],"personal":["no",50,"contents"],"restricted":"no","targets":["method_result:resolve#/methods/resolve/returns"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:resolve#/methods/resolve/returns/additionalProperties"]},
{"run":0,"secret":["no",50,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:resolve#/methods/resolve/returns/properties/binding"]},
{"run":0,"secret":["no",50,"contents"],"personal":["no",90,"contents"],"restricted":"no","targets":["method_result:resolve#/methods/resolve/returns/properties/binding/anyOf/0"]},
{"run":0,"category":0,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:resolve#/methods/resolve/returns/properties/binding/anyOf/1"]},
{"run":0,"category":0,"type":[2,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:resolve#/methods/resolve/returns/properties/catalog_hash"]},
{"run":0,"category":3,"secret":["no",20,"model"],"personal":["no",50,"model"],"restricted":"no","targets":["method_result:resolve#/methods/resolve/returns/properties/subid"]},
{"run":0,"category":8,"type":[11,990],"secret":["no",20,"panel"],"personal":["yes",800,"tiebreak"],"restricted":"yes","reasons":[0],"targets":["state#/fields/actor_id"]},
{"run":0,"category":1,"type":[12,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/authority_rank"]},
{"run":0,"category":9,"type":[13,980],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/capability_id"]},
{"run":0,"category":1,"type":[1,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/category"]},
{"run":0,"category":1,"type":[1,1000],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["state#/fields/component_type"]},
{"run":0,"category":1,"type":[1,830],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/component_type/field_type/one_of/0"]},
{"run":0,"category":1,"type":[1,890],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/component_type/field_type/one_of/1"]},
{"run":0,"category":1,"type":[1,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/consumer_surface"]},
{"run":0,"category":3,"type":[5,1000],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["state#/fields/control_refs"]},
{"run":0,"category":3,"type":[5,990],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/control_refs/field_type/array"]},
{"run":0,"category":0,"type":[14,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/control_source"]},
{"run":0,"category":4,"type":[15,980],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/dbus_path"]},
{"run":0,"category":8,"type":[16,840],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/event_hash"]},
{"run":0,"category":0,"type":[17,800],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/event_id"]},
{"run":0,"category":0,"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/facet"]},
{"run":0,"category":9,"type":[18,1000],"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/idempotency_key"]},
{"run":0,"category":8,"type":[16,960],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/proof_root"]},
{"run":0,"category":4,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["state#/fields/query_scope"]},
{"run":0,"category":0,"type":[2,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/schema_hash"]},
{"run":0,"category":4,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/schema_id"]},
{"run":0,"category":10,"type":[19,810],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/service_name"]},
{"run":0,"category":0,"type":[14,930],"secret":["no",50,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/source_locator"]},
{"run":0,"category":0,"type":[20,920],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/source_subid"]},
{"run":0,"category":0,"type":[9,910],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/source_system"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["state#/fields/statement_refs"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/statement_refs/field_type/array"]},
{"run":0,"category":1,"type":[21,880],"secret":["no",0,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/subid"]},
{"run":0,"category":0,"type":[22,900],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/subject"]},
{"run":0,"category":1,"type":[23,990],"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["state#/fields/tags_touched"]},
{"run":0,"category":1,"type":[23,830],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/tags_touched/field_type/array"]},
{"run":0,"category":4,"type":[7,770],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/tool_name"]},
{"run":0,"category":0,"type":[17,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/uuid"]},
{"run":0,"category":1,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/verb"]},
{"run":0,"category":0,"type":[6,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/version"]}
]}"####,
    }
}
// End source-owned Jev field context.
