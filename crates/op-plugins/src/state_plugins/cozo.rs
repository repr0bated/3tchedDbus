//! CozoDB relational-graph-vector database plugin.
//!
//! Schema derived from CozoDB official documentation (docs.cozodb.org/en/latest/).
//! CozoDB is a Datalog database with dynamic schema — relations are created with
//! `:create` specifying key/value columns and types. The system exposes metadata
//! via `::relations`, `::columns`, `::indices` system ops.
//!
//! Column types (from docs.cozodb.org/en/latest/datatypes.html):
//!   Atomic: Int, Float, Bool, String, Bytes, Uuid, Json, Validity
//!   Composite: \[Type\] (list), (T1, T2) (tuple), <F32; N> (vector)
//!   Special: Any, Any? (nullable)
//!
//! The bridge supplies its existing cognitive Cozo handle; methods do not open
//! another database. Portable archives never invoke SQLite backup APIs.
//! Access levels: normal, protected, read_only, hidden

use schemars::JsonSchema;

use anyhow::Result;
use async_trait::async_trait;
use op_state::{ApplyResult, Checkpoint, DiffMetadata, PluginCapabilities, StateDiff, StatePlugin};
use op_state_store::PluginSchema;
use serde::{Deserialize, Serialize};
use simd_json::OwnedValue as Value;

#[path = "cozo_methods.rs"]
pub mod methods;
pub use methods::dispatch_cozo_method;

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RunQueryInput {
    pub query: String,
    #[serde(default)]
    pub params: std::collections::HashMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ImportRelationsInput {
    /// Native Cozo JSON headers/rows. Existing relations must already exist.
    /// Transactional puts maintain indexes and enable declared triggers.
    pub data: std::collections::BTreeMap<String, methods::RelationRows>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ExportRelationsInput {
    pub relations: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BackupInput {
    /// A short archive label, not a filesystem path. The receipt names a unique
    /// immutable artifact beneath OP_COZO_ARCHIVE_DIR.
    pub path: String,
    /// Empty selects all base relations. Archives reject defaults, triggers,
    /// advanced indexes, hidden relations, and nonempty descriptions because
    /// Cozo 0.7.6 cannot expose/recreate that metadata faithfully here.
    #[serde(default)]
    pub relations: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RestoreInput {
    /// Exact artifact basename from backup's receipt. Existing relation
    /// metadata must match; missing relations are created atomically.
    pub path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListRelationsInput {}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DescribeRelationInput {
    pub name: String,
}

/// Replace one named system inventory; revision zero requires a new namespace.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReplaceSystemGraphInput {
    pub snapshot: op_cozo_store::GraphSnapshot,
    pub expected_revision: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SystemGraphStatusInput {
    pub namespace: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SystemGraphStatusOutput {
    pub snapshot: Option<op_cozo_store::GraphSnapshotReceipt>,
}

/// Refresh only the shared, public topology from committed plugin projections.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RefreshSystemGraphInput {
    pub expected_revision: u64,
}

/// CozoDB column definition — mirrors `::columns` system op output.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct CozoColumn {
    /// Column name.
    #[schemars(extend("x-oscal-subid" = "exp.software.cozo.column.name@v1"))]
    pub name: String,
    /// Column type (Int, Float, Bool, String, Bytes, Uuid, Json, Validity, Any, Any?).
    #[schemars(extend("x-oscal-subid" = "obs.software.cozo.column.type@v1"))]
    pub r#type: String,
    /// Whether this column is a key in the :create specification.
    #[schemars(extend("x-oscal-subid" = "obs.software.cozo.column.is-key@v1"))]
    pub is_key: bool,
    /// Default value for the column.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schemars(extend("x-oscal-subid" = "obs.software.cozo.column.default@v1"))]
    pub default: Option<String>,
    /// Column description.
    #[schemars(extend("x-oscal-subid" = "exp.software.cozo.column.description@v1"))]
    pub description: String,
}

/// CozoDB index definition — mirrors `::indices` system op output.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct CozoIndex {
    pub name: String, // e.g. "relation_name:index_name"
    pub relation: String,
    pub columns: Vec<String>,
}

/// CozoDB trigger — mirrors `::show_triggers` system op output.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct CozoTrigger {
    pub relation: String,
    pub event: String, // "put", "rm", "replace"
    pub query: String,
}

/// CozoDB stored relation — mirrors `::relations` + `::columns` system op output.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct CozoRelation {
    pub name: String,
    pub description: String,
    pub keys: Vec<CozoColumn>,
    pub values: Vec<CozoColumn>,
    pub access_level: String, // normal, protected, read_only, hidden
    pub row_count: Option<u64>,
}

/// CozoDB HNSW vector index — from docs.cozodb.org/en/latest/vector.html
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct CozoHnswIndex {
    pub name: String,
    pub relation: String,
    pub vector_column: String,
    pub dim: u32,
    pub dtype: String, // "f32" or "f64"
    pub m: u32,
    pub ef_construction: u32,
    pub ef_search: u32,
    pub distance: String, // "Cosine", "Euclid", "Dot"
}

/// Top-level CozoDB plugin state — the shape the projection tree exposes.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.software.plugin.cozo.schema@v1"))]
#[schemars(extend("x-oscal-category" = "data"))]
pub struct CozoState {
    /// CozoDB engine type.
    #[schemars(extend("x-oscal-subid" = "src.software.plugin.cozo.engine@v1"))]
    pub engine: String,
    /// Database path (empty for mem).
    #[schemars(extend("x-oscal-subid" = "src.software.plugin.cozo.path@v1"))]
    pub path: String,
    /// CozoDB version.
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.cozo.version@v1"))]
    pub version: String,
    /// Registered database relations.
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.cozo.relations@v1"))]
    pub relations: Vec<CozoRelation>,
    /// Database indices.
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.cozo.indices@v1"))]
    pub indices: Vec<CozoIndex>,
    /// HNSW vector indices.
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.cozo.hnsw-indices@v1"))]
    pub hnsw_indices: Vec<CozoHnswIndex>,
    /// Database triggers.
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.cozo.triggers@v1"))]
    pub triggers: Vec<CozoTrigger>,
    /// Currently running queries count.
    #[schemars(extend("x-oscal-subid" = "obs.software.plugin.cozo.running-queries@v1"))]
    pub running_queries: u32,
}

pub struct CozoPlugin;

impl Default for CozoPlugin {
    fn default() -> Self {
        Self
    }
}

impl CozoPlugin {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl StatePlugin for CozoPlugin {
    fn name(&self) -> &str {
        "cozo"
    }

    fn version(&self) -> &str {
        "2.1.0"
    }

    fn schema(&self) -> Option<PluginSchema> {
        let mut schema = cozo_schema();
        super::common::oscal::ensure_category_metadata_fields(&mut schema);
        Some(schema.subsidiary(|capability| {
            matches!(
                capability,
                "cap.data.cozo.backup.create@v1"
                    | "cap.data.cozo.backup.restore@v1"
                    | "cap.data.cozo.query.run@v1"
                    | "cap.data.cozo.relation.describe@v1"
                    | "cap.data.cozo.relations.export@v1"
                    | "cap.data.cozo.relations.import@v1"
                    | "cap.data.cozo.relations.list@v1"
                    | "cap.data.cozo.system-graph.read@v1"
                    | "cap.data.cozo.system-graph.refresh@v1"
                    | "cap.data.cozo.system-graph.write@v1"
            )
        }))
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
        Ok(true)
    }

    async fn create_checkpoint(&self) -> Result<Checkpoint> {
        Ok(Checkpoint {
            id: uuid::Uuid::new_v4().to_string(),
            plugin: self.name().to_string(),
            timestamp: chrono::Utc::now().timestamp(),
            state_snapshot: simd_json::json!(null),
            backend_checkpoint: None,
        })
    }

    async fn rollback(&self, _checkpoint: &Checkpoint) -> Result<()> {
        Ok(())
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

pub(crate) fn cozo_schema() -> PluginSchema {
    let root = serde_json::to_value(schemars::schema_for!(CozoState))
        .expect("schemars schema serializes to JSON");
    let mut schema = super::schemars_adapter::plugin_schema_from_json(
        "cozo",
        "2.1.0",
        "CozoDB relational-graph-vector database — relations, indices, HNSW, triggers, Datalog",
        &root,
    );
    schema.category = "data".to_string();
    schema.subids.insert(
        "__schema__".to_string(),
        "sch.software.plugin.cozo.schema@v1".to_string(),
    );
    schema.subids.insert(
        "engine".to_string(),
        "src.software.plugin.cozo.engine@v1".to_string(),
    );
    schema.subids.insert(
        "path".to_string(),
        "src.software.plugin.cozo.path@v1".to_string(),
    );
    schema.subids.insert(
        "version".to_string(),
        "obs.software.plugin.cozo.version@v1".to_string(),
    );
    schema.subids.insert(
        "relations".to_string(),
        "obs.software.plugin.cozo.relations@v1".to_string(),
    );
    schema.subids.insert(
        "indices".to_string(),
        "obs.software.plugin.cozo.indices@v1".to_string(),
    );
    schema.subids.insert(
        "hnsw_indices".to_string(),
        "obs.software.plugin.cozo.hnsw-indices@v1".to_string(),
    );
    schema.subids.insert(
        "triggers".to_string(),
        "obs.software.plugin.cozo.triggers@v1".to_string(),
    );
    schema.subids.insert(
        "running_queries".to_string(),
        "obs.software.plugin.cozo.running-queries@v1".to_string(),
    );

    schema.methods.insert(
        "run_query".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            RunQueryInput,
            methods::QueryOutput,
        >(
            "run_query",
            op_state_store::SideEffect::Mutation, // Assuming it could mutate data
            false,
            "cap.data.cozo.query.run@v1",
            "mut.data.cozo.query.run@v1",
        ),
    );
    schema.methods.insert(
        "import_relations".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            ImportRelationsInput,
            methods::ImportOutput,
        >(
            "import_relations",
            op_state_store::SideEffect::Mutation,
            false,
            "cap.data.cozo.relations.import@v1",
            "mut.data.cozo.relations.import@v1",
        ),
    );
    schema.methods.insert(
        "export_relations".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            ExportRelationsInput,
            methods::ExportOutput,
        >(
            "export_relations",
            op_state_store::SideEffect::Read,
            true,
            "cap.data.cozo.relations.export@v1",
            "obs.data.cozo.relations.export@v1",
        ),
    );
    schema.methods.insert(
        "backup".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            BackupInput,
            methods::ArchiveReceipt,
        >(
            "backup",
            op_state_store::SideEffect::Mutation,
            false,
            "cap.data.cozo.backup.create@v1",
            "mut.data.cozo.backup.create@v1",
        ),
    );
    schema.methods.insert(
        "restore".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            RestoreInput,
            methods::RestoreReceipt,
        >(
            "restore",
            op_state_store::SideEffect::Mutation,
            false,
            "cap.data.cozo.backup.restore@v1",
            "mut.data.cozo.backup.restore@v1",
        ),
    );
    schema.methods.insert(
        "list_relations".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            ListRelationsInput,
            methods::ListRelationsOutput,
        >(
            "list_relations",
            op_state_store::SideEffect::Read,
            true,
            "cap.data.cozo.relations.list@v1",
            "obs.data.cozo.relations.list@v1",
        ),
    );
    schema.methods.insert(
        "describe_relation".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            DescribeRelationInput,
            methods::RelationDescription,
        >(
            "describe_relation",
            op_state_store::SideEffect::Read,
            true,
            "cap.data.cozo.relation.describe@v1",
            "obs.data.cozo.relation.describe@v1",
        ),
    );

    schema.capabilities.insert(
        "cap.data.cozo.query.run@v1".to_string(),
        op_state_store::CapabilityDecl {
            id: "cap.data.cozo.query.run@v1".to_string(),
            description: "Grants: run_query.".to_string(),
        },
    );
    schema.capabilities.insert(
        "cap.data.cozo.relations.import@v1".to_string(),
        op_state_store::CapabilityDecl {
            id: "cap.data.cozo.relations.import@v1".to_string(),
            description: "Grants: import_relations.".to_string(),
        },
    );
    schema.capabilities.insert(
        "cap.data.cozo.relations.export@v1".to_string(),
        op_state_store::CapabilityDecl {
            id: "cap.data.cozo.relations.export@v1".to_string(),
            description: "Grants: export_relations.".to_string(),
        },
    );
    schema.capabilities.insert(
        "cap.data.cozo.backup.create@v1".to_string(),
        op_state_store::CapabilityDecl {
            id: "cap.data.cozo.backup.create@v1".to_string(),
            description: "Grants: backup.".to_string(),
        },
    );
    schema.capabilities.insert(
        "cap.data.cozo.backup.restore@v1".to_string(),
        op_state_store::CapabilityDecl {
            id: "cap.data.cozo.backup.restore@v1".to_string(),
            description: "Grants: restore.".to_string(),
        },
    );
    schema.capabilities.insert(
        "cap.data.cozo.relations.list@v1".to_string(),
        op_state_store::CapabilityDecl {
            id: "cap.data.cozo.relations.list@v1".to_string(),
            description: "Grants: list_relations.".to_string(),
        },
    );
    schema.capabilities.insert(
        "cap.data.cozo.relation.describe@v1".to_string(),
        op_state_store::CapabilityDecl {
            id: "cap.data.cozo.relation.describe@v1".to_string(),
            description: "Grants: describe_relation.".to_string(),
        },
    );

    use super::plugin_scaffold_helpers::method_decl_from_schemars_with_output as graph_method;
    use op_cozo_store::{
        GraphEdgePage, GraphEdgeQuery, GraphNamespacePage, GraphNamespaceQuery, GraphNodePage,
        GraphNodeQuery, GraphSnapshotReceipt, GraphTraversal, GraphTraversalQuery,
    };
    use op_state_store::{CapabilityDecl, SideEffect};

    let graph_methods = [
        graph_method::<GraphNamespaceQuery, GraphNamespacePage>(
            "list_system_graphs",
            SideEffect::Read,
            true,
            "cap.data.cozo.system-graph.read@v1",
            "obs.data.cozo.system-graph.list@v1",
        ),
        graph_method::<ReplaceSystemGraphInput, GraphSnapshotReceipt>(
            "replace_system_graph",
            SideEffect::Mutation,
            false,
            "cap.data.cozo.system-graph.write@v1",
            "mut.data.cozo.system-graph.replace@v1",
        ),
        graph_method::<RefreshSystemGraphInput, GraphSnapshotReceipt>(
            "refresh_system_graph",
            SideEffect::Mutation,
            false,
            "cap.data.cozo.system-graph.refresh@v1",
            "mut.data.cozo.system-graph.refresh@v1",
        ),
        graph_method::<SystemGraphStatusInput, SystemGraphStatusOutput>(
            "system_graph_status",
            SideEffect::Read,
            true,
            "cap.data.cozo.system-graph.read@v1",
            "obs.data.cozo.system-graph.status@v1",
        ),
        graph_method::<GraphNodeQuery, GraphNodePage>(
            "query_system_graph_nodes",
            SideEffect::Read,
            true,
            "cap.data.cozo.system-graph.read@v1",
            "obs.data.cozo.system-graph.nodes@v1",
        ),
        graph_method::<GraphEdgeQuery, GraphEdgePage>(
            "query_system_graph_edges",
            SideEffect::Read,
            true,
            "cap.data.cozo.system-graph.read@v1",
            "obs.data.cozo.system-graph.edges@v1",
        ),
        graph_method::<GraphTraversalQuery, GraphTraversal>(
            "traverse_system_graph",
            SideEffect::Read,
            true,
            "cap.data.cozo.system-graph.read@v1",
            "obs.data.cozo.system-graph.traverse@v1",
        ),
    ];
    for method in graph_methods {
        schema.methods.insert(method.name.clone(), method);
    }
    for (id, description) in [
        (
            "cap.data.cozo.system-graph.write@v1",
            "Replace a named system inventory with revision conflict detection.",
        ),
        (
            "cap.data.cozo.system-graph.refresh@v1",
            "Refresh shared system topology from committed public plugin state.",
        ),
        (
            "cap.data.cozo.system-graph.read@v1",
            "Read bounded system graph pages and dependency traversals; no arbitrary queries.",
        ),
    ] {
        schema.capabilities.insert(
            id.into(),
            CapabilityDecl {
                id: id.into(),
                description: description.into(),
            },
        );
    }
    schema
}

inventory::submit! {
    crate::default_registry::PluginReg::new("cozo", |_ctx| std::sync::Arc::new(CozoPlugin::new()))
}

// Source-owned Jev field context. Candidate classifications require review.
inventory::submit! {
    op_blob::field_context::PluginFieldContexts {
        plugin_id: "cozo",
        contract_sha256: "96275139029337c9d4e17e1f20888cad8b3de9bb1c656ecccb08cb16e4e06ae5",
        annotations_json: r####"{"version":2,"runs":[{"model":"jev-1.16.0","questions_sha256":"ccbfe5b0f3852cf895b03e49d8f616019e7b471535a6ecde2ba77def254c27a3","date":"2026-12-28"}],"categories":["identifiers_references","text_markup_structured_content","quantities","enumerations_sets_choice","coding_vcs_software_architecture","temporal_date_time","ui_presentation_expressions","media_files_assets","geospatial_physical_measurement","security_secrets_cryptography","devops_cloud_sre","networking_infrastructure_systems"],"types":["name","display_text","cursor","enum","record_ref","limit","version","timestamp","explanation","git_oid","query","archive","measurement","count","digest","file_path","permission","uri"],"restricted_reasons":["recorded_content"],"labels":[
{"run":0,"secret":["unresolved",240,"contents"],"personal":["unresolved",70,"contents"],"restricted":"unresolved","targets":["method_input:backup#/methods/backup/args"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_input:backup#/methods/backup/args/additionalProperties"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"unresolved","targets":["method_input:backup#/methods/backup/args/properties/path"]},
{"run":0,"category":0,"secret":["no",10,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_input:backup#/methods/backup/args/properties/relations"]},
{"run":0,"category":0,"secret":["no",40,"model"],"personal":["no",150,"model"],"restricted":"no","targets":["method_input:backup#/methods/backup/args/properties/relations/items"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",160,"contents"],"restricted":"no","targets":["method_input:describe_relation#/methods/describe_relation/args"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_input:describe_relation#/methods/describe_relation/args/additionalProperties"]},
{"run":0,"category":0,"type":[0,950],"secret":["no",10,"model"],"personal":["no",130,"model"],"restricted":"no","targets":["method_input:describe_relation#/methods/describe_relation/args/properties/name"]},
{"run":0,"secret":["unresolved",70,"contents"],"personal":["unresolved",210,"contents"],"restricted":"unresolved","targets":["method_input:export_relations#/methods/export_relations/args"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",60,"schema"],"restricted":"no","targets":["method_input:export_relations#/methods/export_relations/args/additionalProperties"]},
{"run":0,"secret":["unresolved",60,"contents"],"personal":["unresolved",360,"contents"],"restricted":"unresolved","targets":["method_input:export_relations#/methods/export_relations/args/properties/relations"]},
{"run":0,"category":0,"secret":["no",30,"model"],"personal":["no",200,"model"],"restricted":"no","targets":["method_input:export_relations#/methods/export_relations/args/properties/relations/items"]},
{"run":0,"secret":["unresolved",80,"contents"],"personal":["unresolved",320,"contents"],"restricted":"unresolved","targets":["method_input:import_relations#/methods/import_relations/args"]},
{"run":0,"secret":["unresolved",30,"contents"],"personal":["unresolved",340,"contents"],"restricted":"unresolved","targets":["method_input:import_relations#/methods/import_relations/args/$defs/RelationRows","method_result:export_relations#/methods/export_relations/returns/$defs/RelationRows","method_result:run_query#/methods/run_query/returns/$defs/RelationRows"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",130,"schema"],"restricted":"no","targets":["method_input:import_relations#/methods/import_relations/args/$defs/RelationRows/additionalProperties","method_result:export_relations#/methods/export_relations/returns/$defs/RelationRows/additionalProperties","method_result:run_query#/methods/run_query/returns/$defs/RelationRows/additionalProperties"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_input:import_relations#/methods/import_relations/args/$defs/RelationRows/properties/headers","method_result:export_relations#/methods/export_relations/returns/$defs/RelationRows/properties/headers","method_result:run_query#/methods/run_query/returns/$defs/RelationRows/properties/headers"]},
{"run":0,"category":1,"type":[1,890],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:import_relations#/methods/import_relations/args/$defs/RelationRows/properties/headers/items","method_result:export_relations#/methods/export_relations/returns/$defs/RelationRows/properties/headers/items","method_result:run_query#/methods/run_query/returns/$defs/RelationRows/properties/headers/items"]},
{"run":0,"secret":["unresolved",60,"contents"],"personal":["unresolved",320,"contents"],"restricted":"unresolved","targets":["method_input:import_relations#/methods/import_relations/args/$defs/RelationRows/properties/rows","method_result:export_relations#/methods/export_relations/returns/$defs/RelationRows/properties/rows","method_result:run_query#/methods/run_query/returns/$defs/RelationRows/properties/rows"]},
{"run":0,"secret":["unresolved",40,"contents"],"personal":["unresolved",240,"contents"],"restricted":"unresolved","targets":["method_input:import_relations#/methods/import_relations/args/$defs/RelationRows/properties/rows/items","method_result:export_relations#/methods/export_relations/returns/$defs/RelationRows/properties/rows/items","method_result:run_query#/methods/run_query/returns/$defs/RelationRows/properties/rows/items"]},
{"run":0,"secret":["no",40,"model"],"personal":["no",260,"model"],"restricted":"unresolved","targets":["method_input:import_relations#/methods/import_relations/args/$defs/RelationRows/properties/rows/items/items","method_result:export_relations#/methods/export_relations/returns/$defs/RelationRows/properties/rows/items/items","method_result:run_query#/methods/run_query/returns/$defs/RelationRows/properties/rows/items/items"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_input:import_relations#/methods/import_relations/args/additionalProperties"]},
{"run":0,"secret":["unresolved",150,"contents"],"personal":["unresolved",70,"contents"],"restricted":"unresolved","targets":["method_input:import_relations#/methods/import_relations/args/properties/data"]},
{"run":0,"secret":["unresolved",40,"contents"],"personal":["unresolved",130,"contents"],"restricted":"unresolved","targets":["method_input:import_relations#/methods/import_relations/args/properties/data/additionalProperties"]},
{"run":0,"secret":["unresolved",60,"contents"],"personal":["unresolved",370,"contents"],"restricted":"unresolved","targets":["method_input:list_relations#/methods/list_relations/args"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_input:list_relations#/methods/list_relations/args/additionalProperties"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",50,"contents"],"restricted":"no","targets":["method_input:list_system_graphs#/methods/list_system_graphs/args"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_input:list_system_graphs#/methods/list_system_graphs/args/additionalProperties"]},
{"run":0,"category":0,"type":[2,710],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:list_system_graphs#/methods/list_system_graphs/args/properties/after_namespace"]},
{"run":0,"category":2,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:list_system_graphs#/methods/list_system_graphs/args/properties/limit"]},
{"run":0,"secret":["no",50,"contents"],"personal":["no",90,"contents"],"restricted":"no","targets":["method_input:query_system_graph_edges#/methods/query_system_graph_edges/args"]},
{"run":0,"category":3,"type":[3,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:query_system_graph_edges#/methods/query_system_graph_edges/args/$defs/GraphDirection","method_input:traverse_system_graph#/methods/traverse_system_graph/args/$defs/GraphDirection"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",60,"contents"],"restricted":"no","targets":["method_input:query_system_graph_edges#/methods/query_system_graph_edges/args/$defs/GraphEdgeKey","method_result:query_system_graph_edges#/methods/query_system_graph_edges/returns/$defs/GraphEdgeKey"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_input:query_system_graph_edges#/methods/query_system_graph_edges/args/$defs/GraphEdgeKey/additionalProperties","method_result:query_system_graph_edges#/methods/query_system_graph_edges/returns/$defs/GraphEdgeKey/additionalProperties"]},
{"run":0,"category":0,"type":[4,830],"secret":["no",10,"model"],"personal":["no",90,"model"],"restricted":"no","targets":["method_input:query_system_graph_edges#/methods/query_system_graph_edges/args/$defs/GraphEdgeKey/properties/dst","method_result:query_system_graph_edges#/methods/query_system_graph_edges/returns/$defs/GraphEdgeKey/properties/dst"]},
{"run":0,"category":3,"type":[3,730],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:query_system_graph_edges#/methods/query_system_graph_edges/args/$defs/GraphEdgeKey/properties/relation","method_result:query_system_graph_edges#/methods/query_system_graph_edges/returns/$defs/GraphEdgeKey/properties/relation"]},
{"run":0,"category":0,"type":[4,850],"secret":["no",10,"model"],"personal":["no",110,"model"],"restricted":"no","targets":["method_input:query_system_graph_edges#/methods/query_system_graph_edges/args/$defs/GraphEdgeKey/properties/src","method_result:query_system_graph_edges#/methods/query_system_graph_edges/returns/$defs/GraphEdgeKey/properties/src"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_input:query_system_graph_edges#/methods/query_system_graph_edges/args/additionalProperties"]},
{"run":0,"category":0,"type":[2,960],"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_input:query_system_graph_edges#/methods/query_system_graph_edges/args/properties/after"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_input:query_system_graph_edges#/methods/query_system_graph_edges/args/properties/after/anyOf/0"]},
{"run":0,"category":0,"type":[2,830],"secret":["no",0,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_input:query_system_graph_edges#/methods/query_system_graph_edges/args/properties/after/anyOf/1"]},
{"run":0,"category":3,"type":[3,1000],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_input:query_system_graph_edges#/methods/query_system_graph_edges/args/properties/direction"]},
{"run":0,"category":2,"type":[5,700],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:query_system_graph_edges#/methods/query_system_graph_edges/args/properties/limit"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:query_system_graph_edges#/methods/query_system_graph_edges/args/properties/namespace"]},
{"run":0,"category":0,"type":[4,740],"secret":["no",10,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_input:query_system_graph_edges#/methods/query_system_graph_edges/args/properties/node_id"]},
{"run":0,"category":0,"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:query_system_graph_edges#/methods/query_system_graph_edges/args/properties/relation"]},
{"run":0,"category":0,"type":[6,980],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:query_system_graph_edges#/methods/query_system_graph_edges/args/properties/revision"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",100,"contents"],"restricted":"no","targets":["method_input:query_system_graph_nodes#/methods/query_system_graph_nodes/args"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_input:query_system_graph_nodes#/methods/query_system_graph_nodes/args/additionalProperties"]},
{"run":0,"category":0,"type":[2,800],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:query_system_graph_nodes#/methods/query_system_graph_nodes/args/properties/after_id"]},
{"run":0,"category":3,"type":[3,1000],"secret":["no",0,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:query_system_graph_nodes#/methods/query_system_graph_nodes/args/properties/kind"]},
{"run":0,"category":2,"type":[5,770],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:query_system_graph_nodes#/methods/query_system_graph_nodes/args/properties/limit"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:query_system_graph_nodes#/methods/query_system_graph_nodes/args/properties/namespace"]},
{"run":0,"category":0,"type":[6,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:query_system_graph_nodes#/methods/query_system_graph_nodes/args/properties/revision"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:refresh_system_graph#/methods/refresh_system_graph/args"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_input:refresh_system_graph#/methods/refresh_system_graph/args/additionalProperties"]},
{"run":0,"category":0,"type":[6,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:refresh_system_graph#/methods/refresh_system_graph/args/properties/expected_revision"]},
{"run":0,"secret":["unresolved",40,"contents"],"personal":["unresolved",30,"contents"],"restricted":"unresolved","targets":["method_input:replace_system_graph#/methods/replace_system_graph/args"]},
{"run":0,"category":1,"secret":["no",10,"model"],"personal":["no",50,"model"],"restricted":"no","targets":["method_input:replace_system_graph#/methods/replace_system_graph/args/$defs/GraphAssertion","method_result:query_system_graph_edges#/methods/query_system_graph_edges/returns/$defs/GraphAssertion","method_result:traverse_system_graph#/methods/traverse_system_graph/returns/$defs/GraphAssertion"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",70,"contents"],"restricted":"unresolved","targets":["method_input:replace_system_graph#/methods/replace_system_graph/args/$defs/GraphEdge","method_result:query_system_graph_edges#/methods/query_system_graph_edges/returns/$defs/GraphEdge","method_result:traverse_system_graph#/methods/traverse_system_graph/returns/$defs/GraphEdge"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_input:replace_system_graph#/methods/replace_system_graph/args/$defs/GraphEdge/additionalProperties","method_result:query_system_graph_edges#/methods/query_system_graph_edges/returns/$defs/GraphEdge/additionalProperties","method_result:traverse_system_graph#/methods/traverse_system_graph/returns/$defs/GraphEdge/additionalProperties"]},
{"run":0,"secret":["unresolved",70,"contents"],"personal":["unresolved",60,"contents"],"restricted":"unresolved","targets":["method_input:replace_system_graph#/methods/replace_system_graph/args/$defs/GraphEdge/properties/attributes","method_result:query_system_graph_edges#/methods/query_system_graph_edges/returns/$defs/GraphEdge/properties/attributes","method_result:traverse_system_graph#/methods/traverse_system_graph/returns/$defs/GraphEdge/properties/attributes"]},
{"run":0,"secret":["no",70,"model"],"personal":["no",100,"model"],"restricted":"unresolved","targets":["method_input:replace_system_graph#/methods/replace_system_graph/args/$defs/GraphEdge/properties/attributes/additionalProperties","method_result:query_system_graph_edges#/methods/query_system_graph_edges/returns/$defs/GraphEdge/properties/attributes/additionalProperties","method_result:traverse_system_graph#/methods/traverse_system_graph/returns/$defs/GraphEdge/properties/attributes/additionalProperties"]},
{"run":0,"category":0,"type":[4,880],"secret":["no",10,"model"],"personal":["no",90,"model"],"restricted":"no","targets":["method_input:replace_system_graph#/methods/replace_system_graph/args/$defs/GraphEdge/properties/dst","method_result:query_system_graph_edges#/methods/query_system_graph_edges/returns/$defs/GraphEdge/properties/dst","method_result:traverse_system_graph#/methods/traverse_system_graph/returns/$defs/GraphEdge/properties/dst"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",60,"contents"],"restricted":"no","targets":["method_input:replace_system_graph#/methods/replace_system_graph/args/$defs/GraphEdge/properties/evidence","method_result:query_system_graph_edges#/methods/query_system_graph_edges/returns/$defs/GraphEdge/properties/evidence","method_result:traverse_system_graph#/methods/traverse_system_graph/returns/$defs/GraphEdge/properties/evidence"]},
{"run":0,"secret":["no",40,"contents"],"personal":["no",60,"contents"],"restricted":"no","targets":["method_input:replace_system_graph#/methods/replace_system_graph/args/$defs/GraphEdge/properties/evidence/items","method_result:query_system_graph_edges#/methods/query_system_graph_edges/returns/$defs/GraphEdge/properties/evidence/items","method_result:traverse_system_graph#/methods/traverse_system_graph/returns/$defs/GraphEdge/properties/evidence/items"]},
{"run":0,"category":3,"type":[3,860],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:replace_system_graph#/methods/replace_system_graph/args/$defs/GraphEdge/properties/relation","method_result:query_system_graph_edges#/methods/query_system_graph_edges/returns/$defs/GraphEdge/properties/relation","method_result:traverse_system_graph#/methods/traverse_system_graph/returns/$defs/GraphEdge/properties/relation"]},
{"run":0,"category":0,"type":[4,840],"secret":["no",10,"model"],"personal":["no",90,"model"],"restricted":"no","targets":["method_input:replace_system_graph#/methods/replace_system_graph/args/$defs/GraphEdge/properties/src","method_result:query_system_graph_edges#/methods/query_system_graph_edges/returns/$defs/GraphEdge/properties/src","method_result:traverse_system_graph#/methods/traverse_system_graph/returns/$defs/GraphEdge/properties/src"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",70,"contents"],"restricted":"no","targets":["method_input:replace_system_graph#/methods/replace_system_graph/args/$defs/GraphEvidence","method_result:query_system_graph_edges#/methods/query_system_graph_edges/returns/$defs/GraphEvidence","method_result:traverse_system_graph#/methods/traverse_system_graph/returns/$defs/GraphEvidence"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_input:replace_system_graph#/methods/replace_system_graph/args/$defs/GraphEvidence/additionalProperties","method_result:query_system_graph_edges#/methods/query_system_graph_edges/returns/$defs/GraphEvidence/additionalProperties","method_result:traverse_system_graph#/methods/traverse_system_graph/returns/$defs/GraphEvidence/additionalProperties"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",100,"contents"],"restricted":"no","targets":["method_input:replace_system_graph#/methods/replace_system_graph/args/$defs/GraphEvidence/properties/assertion","method_result:query_system_graph_edges#/methods/query_system_graph_edges/returns/$defs/GraphEvidence/properties/assertion","method_result:traverse_system_graph#/methods/traverse_system_graph/returns/$defs/GraphEvidence/properties/assertion"]},
{"run":0,"category":0,"secret":["no",20,"model"],"personal":["no",40,"model"],"restricted":"no","targets":["method_input:replace_system_graph#/methods/replace_system_graph/args/$defs/GraphEvidence/properties/locator","method_result:query_system_graph_edges#/methods/query_system_graph_edges/returns/$defs/GraphEvidence/properties/locator","method_result:traverse_system_graph#/methods/traverse_system_graph/returns/$defs/GraphEvidence/properties/locator"]},
{"run":0,"category":0,"secret":["no",20,"model"],"personal":["no",60,"model"],"restricted":"no","targets":["method_input:replace_system_graph#/methods/replace_system_graph/args/$defs/GraphEvidence/properties/source","method_result:query_system_graph_edges#/methods/query_system_graph_edges/returns/$defs/GraphEvidence/properties/source","method_result:traverse_system_graph#/methods/traverse_system_graph/returns/$defs/GraphEvidence/properties/source"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",90,"contents"],"restricted":"unresolved","targets":["method_input:replace_system_graph#/methods/replace_system_graph/args/$defs/GraphNode","method_result:query_system_graph_nodes#/methods/query_system_graph_nodes/returns/$defs/GraphNode"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",60,"schema"],"restricted":"no","targets":["method_input:replace_system_graph#/methods/replace_system_graph/args/$defs/GraphNode/additionalProperties","method_result:query_system_graph_nodes#/methods/query_system_graph_nodes/returns/$defs/GraphNode/additionalProperties"]},
{"run":0,"secret":["unresolved",80,"contents"],"personal":["unresolved",110,"contents"],"restricted":"unresolved","targets":["method_input:replace_system_graph#/methods/replace_system_graph/args/$defs/GraphNode/properties/attributes","method_result:query_system_graph_nodes#/methods/query_system_graph_nodes/returns/$defs/GraphNode/properties/attributes"]},
{"run":0,"secret":["no",90,"model"],"personal":["no",140,"model"],"restricted":"unresolved","targets":["method_input:replace_system_graph#/methods/replace_system_graph/args/$defs/GraphNode/properties/attributes/additionalProperties","method_result:query_system_graph_nodes#/methods/query_system_graph_nodes/returns/$defs/GraphNode/properties/attributes/additionalProperties"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",40,"model"],"restricted":"no","targets":["method_input:replace_system_graph#/methods/replace_system_graph/args/$defs/GraphNode/properties/id","method_result:query_system_graph_nodes#/methods/query_system_graph_nodes/returns/$defs/GraphNode/properties/id"]},
{"run":0,"category":3,"type":[3,1000],"secret":["no",0,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:replace_system_graph#/methods/replace_system_graph/args/$defs/GraphNode/properties/kind","method_result:query_system_graph_nodes#/methods/query_system_graph_nodes/returns/$defs/GraphNode/properties/kind"]},
{"run":0,"category":1,"type":[1,810],"secret":["no",10,"model"],"personal":["no",150,"model"],"restricted":"no","targets":["method_input:replace_system_graph#/methods/replace_system_graph/args/$defs/GraphNode/properties/label","method_result:query_system_graph_nodes#/methods/query_system_graph_nodes/returns/$defs/GraphNode/properties/label"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",60,"contents"],"restricted":"unresolved","targets":["method_input:replace_system_graph#/methods/replace_system_graph/args/$defs/GraphProvenance","method_result:list_system_graphs#/methods/list_system_graphs/returns/$defs/GraphProvenance","method_result:query_system_graph_edges#/methods/query_system_graph_edges/returns/$defs/GraphProvenance","method_result:query_system_graph_nodes#/methods/query_system_graph_nodes/returns/$defs/GraphProvenance","method_result:refresh_system_graph#/methods/refresh_system_graph/returns/$defs/GraphProvenance","method_result:replace_system_graph#/methods/replace_system_graph/returns/$defs/GraphProvenance","method_result:system_graph_status#/methods/system_graph_status/returns/$defs/GraphProvenance","method_result:traverse_system_graph#/methods/traverse_system_graph/returns/$defs/GraphProvenance"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",60,"schema"],"restricted":"no","targets":["method_input:replace_system_graph#/methods/replace_system_graph/args/$defs/GraphProvenance/additionalProperties","method_result:list_system_graphs#/methods/list_system_graphs/returns/$defs/GraphProvenance/additionalProperties","method_result:query_system_graph_edges#/methods/query_system_graph_edges/returns/$defs/GraphProvenance/additionalProperties","method_result:query_system_graph_nodes#/methods/query_system_graph_nodes/returns/$defs/GraphProvenance/additionalProperties","method_result:refresh_system_graph#/methods/refresh_system_graph/returns/$defs/GraphProvenance/additionalProperties","method_result:replace_system_graph#/methods/replace_system_graph/returns/$defs/GraphProvenance/additionalProperties","method_result:system_graph_status#/methods/system_graph_status/returns/$defs/GraphProvenance/additionalProperties","method_result:traverse_system_graph#/methods/traverse_system_graph/returns/$defs/GraphProvenance/additionalProperties"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:replace_system_graph#/methods/replace_system_graph/args/$defs/GraphProvenance/properties/coverage","method_result:list_system_graphs#/methods/list_system_graphs/returns/$defs/GraphProvenance/properties/coverage","method_result:query_system_graph_edges#/methods/query_system_graph_edges/returns/$defs/GraphProvenance/properties/coverage","method_result:query_system_graph_nodes#/methods/query_system_graph_nodes/returns/$defs/GraphProvenance/properties/coverage","method_result:refresh_system_graph#/methods/refresh_system_graph/returns/$defs/GraphProvenance/properties/coverage","method_result:replace_system_graph#/methods/replace_system_graph/returns/$defs/GraphProvenance/properties/coverage","method_result:system_graph_status#/methods/system_graph_status/returns/$defs/GraphProvenance/properties/coverage","method_result:traverse_system_graph#/methods/traverse_system_graph/returns/$defs/GraphProvenance/properties/coverage"]},
{"run":0,"category":4,"secret":["no",10,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_input:replace_system_graph#/methods/replace_system_graph/args/$defs/GraphProvenance/properties/coverage/items","method_result:list_system_graphs#/methods/list_system_graphs/returns/$defs/GraphProvenance/properties/coverage/items","method_result:query_system_graph_edges#/methods/query_system_graph_edges/returns/$defs/GraphProvenance/properties/coverage/items","method_result:query_system_graph_nodes#/methods/query_system_graph_nodes/returns/$defs/GraphProvenance/properties/coverage/items","method_result:refresh_system_graph#/methods/refresh_system_graph/returns/$defs/GraphProvenance/properties/coverage/items","method_result:replace_system_graph#/methods/replace_system_graph/returns/$defs/GraphProvenance/properties/coverage/items","method_result:system_graph_status#/methods/system_graph_status/returns/$defs/GraphProvenance/properties/coverage/items","method_result:traverse_system_graph#/methods/traverse_system_graph/returns/$defs/GraphProvenance/properties/coverage/items"]},
{"run":0,"category":5,"type":[7,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:replace_system_graph#/methods/replace_system_graph/args/$defs/GraphProvenance/properties/generated_at","method_result:list_system_graphs#/methods/list_system_graphs/returns/$defs/GraphProvenance/properties/generated_at","method_result:query_system_graph_edges#/methods/query_system_graph_edges/returns/$defs/GraphProvenance/properties/generated_at","method_result:query_system_graph_nodes#/methods/query_system_graph_nodes/returns/$defs/GraphProvenance/properties/generated_at","method_result:refresh_system_graph#/methods/refresh_system_graph/returns/$defs/GraphProvenance/properties/generated_at","method_result:replace_system_graph#/methods/replace_system_graph/returns/$defs/GraphProvenance/properties/generated_at","method_result:system_graph_status#/methods/system_graph_status/returns/$defs/GraphProvenance/properties/generated_at","method_result:traverse_system_graph#/methods/traverse_system_graph/returns/$defs/GraphProvenance/properties/generated_at"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",20,"contents"],"restricted":"unresolved","targets":["method_input:replace_system_graph#/methods/replace_system_graph/args/$defs/GraphProvenance/properties/inputs","method_result:list_system_graphs#/methods/list_system_graphs/returns/$defs/GraphProvenance/properties/inputs","method_result:query_system_graph_edges#/methods/query_system_graph_edges/returns/$defs/GraphProvenance/properties/inputs","method_result:query_system_graph_nodes#/methods/query_system_graph_nodes/returns/$defs/GraphProvenance/properties/inputs","method_result:refresh_system_graph#/methods/refresh_system_graph/returns/$defs/GraphProvenance/properties/inputs","method_result:replace_system_graph#/methods/replace_system_graph/returns/$defs/GraphProvenance/properties/inputs","method_result:system_graph_status#/methods/system_graph_status/returns/$defs/GraphProvenance/properties/inputs","method_result:traverse_system_graph#/methods/traverse_system_graph/returns/$defs/GraphProvenance/properties/inputs"]},
{"run":0,"category":0,"secret":["no",50,"model"],"personal":["no",60,"model"],"restricted":"unresolved","targets":["method_input:replace_system_graph#/methods/replace_system_graph/args/$defs/GraphProvenance/properties/inputs/additionalProperties","method_result:list_system_graphs#/methods/list_system_graphs/returns/$defs/GraphProvenance/properties/inputs/additionalProperties","method_result:query_system_graph_edges#/methods/query_system_graph_edges/returns/$defs/GraphProvenance/properties/inputs/additionalProperties","method_result:query_system_graph_nodes#/methods/query_system_graph_nodes/returns/$defs/GraphProvenance/properties/inputs/additionalProperties","method_result:refresh_system_graph#/methods/refresh_system_graph/returns/$defs/GraphProvenance/properties/inputs/additionalProperties","method_result:replace_system_graph#/methods/replace_system_graph/returns/$defs/GraphProvenance/properties/inputs/additionalProperties","method_result:system_graph_status#/methods/system_graph_status/returns/$defs/GraphProvenance/properties/inputs/additionalProperties","method_result:traverse_system_graph#/methods/traverse_system_graph/returns/$defs/GraphProvenance/properties/inputs/additionalProperties"]},
{"run":0,"category":3,"type":[3,1000],"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:replace_system_graph#/methods/replace_system_graph/args/$defs/GraphProvenance/properties/kind","method_result:list_system_graphs#/methods/list_system_graphs/returns/$defs/GraphProvenance/properties/kind","method_result:query_system_graph_edges#/methods/query_system_graph_edges/returns/$defs/GraphProvenance/properties/kind","method_result:query_system_graph_nodes#/methods/query_system_graph_nodes/returns/$defs/GraphProvenance/properties/kind","method_result:refresh_system_graph#/methods/refresh_system_graph/returns/$defs/GraphProvenance/properties/kind","method_result:replace_system_graph#/methods/replace_system_graph/returns/$defs/GraphProvenance/properties/kind","method_result:system_graph_status#/methods/system_graph_status/returns/$defs/GraphProvenance/properties/kind","method_result:traverse_system_graph#/methods/traverse_system_graph/returns/$defs/GraphProvenance/properties/kind"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:replace_system_graph#/methods/replace_system_graph/args/$defs/GraphProvenance/properties/limitations","method_result:list_system_graphs#/methods/list_system_graphs/returns/$defs/GraphProvenance/properties/limitations","method_result:query_system_graph_edges#/methods/query_system_graph_edges/returns/$defs/GraphProvenance/properties/limitations","method_result:query_system_graph_nodes#/methods/query_system_graph_nodes/returns/$defs/GraphProvenance/properties/limitations","method_result:refresh_system_graph#/methods/refresh_system_graph/returns/$defs/GraphProvenance/properties/limitations","method_result:replace_system_graph#/methods/replace_system_graph/returns/$defs/GraphProvenance/properties/limitations","method_result:system_graph_status#/methods/system_graph_status/returns/$defs/GraphProvenance/properties/limitations","method_result:traverse_system_graph#/methods/traverse_system_graph/returns/$defs/GraphProvenance/properties/limitations"]},
{"run":0,"category":1,"type":[8,870],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:replace_system_graph#/methods/replace_system_graph/args/$defs/GraphProvenance/properties/limitations/items","method_result:list_system_graphs#/methods/list_system_graphs/returns/$defs/GraphProvenance/properties/limitations/items","method_result:query_system_graph_edges#/methods/query_system_graph_edges/returns/$defs/GraphProvenance/properties/limitations/items","method_result:query_system_graph_nodes#/methods/query_system_graph_nodes/returns/$defs/GraphProvenance/properties/limitations/items","method_result:refresh_system_graph#/methods/refresh_system_graph/returns/$defs/GraphProvenance/properties/limitations/items","method_result:replace_system_graph#/methods/replace_system_graph/returns/$defs/GraphProvenance/properties/limitations/items","method_result:system_graph_status#/methods/system_graph_status/returns/$defs/GraphProvenance/properties/limitations/items","method_result:traverse_system_graph#/methods/traverse_system_graph/returns/$defs/GraphProvenance/properties/limitations/items"]},
{"run":0,"category":0,"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:replace_system_graph#/methods/replace_system_graph/args/$defs/GraphProvenance/properties/release_id","method_result:list_system_graphs#/methods/list_system_graphs/returns/$defs/GraphProvenance/properties/release_id","method_result:query_system_graph_edges#/methods/query_system_graph_edges/returns/$defs/GraphProvenance/properties/release_id","method_result:query_system_graph_nodes#/methods/query_system_graph_nodes/returns/$defs/GraphProvenance/properties/release_id","method_result:refresh_system_graph#/methods/refresh_system_graph/returns/$defs/GraphProvenance/properties/release_id","method_result:replace_system_graph#/methods/replace_system_graph/returns/$defs/GraphProvenance/properties/release_id","method_result:system_graph_status#/methods/system_graph_status/returns/$defs/GraphProvenance/properties/release_id","method_result:traverse_system_graph#/methods/traverse_system_graph/returns/$defs/GraphProvenance/properties/release_id"]},
{"run":0,"category":4,"type":[9,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:replace_system_graph#/methods/replace_system_graph/args/$defs/GraphProvenance/properties/source_commit","method_result:list_system_graphs#/methods/list_system_graphs/returns/$defs/GraphProvenance/properties/source_commit","method_result:query_system_graph_edges#/methods/query_system_graph_edges/returns/$defs/GraphProvenance/properties/source_commit","method_result:query_system_graph_nodes#/methods/query_system_graph_nodes/returns/$defs/GraphProvenance/properties/source_commit","method_result:refresh_system_graph#/methods/refresh_system_graph/returns/$defs/GraphProvenance/properties/source_commit","method_result:replace_system_graph#/methods/replace_system_graph/returns/$defs/GraphProvenance/properties/source_commit","method_result:system_graph_status#/methods/system_graph_status/returns/$defs/GraphProvenance/properties/source_commit","method_result:traverse_system_graph#/methods/traverse_system_graph/returns/$defs/GraphProvenance/properties/source_commit"]},
{"run":0,"category":3,"type":[3,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:replace_system_graph#/methods/replace_system_graph/args/$defs/GraphProvenanceKind","method_result:list_system_graphs#/methods/list_system_graphs/returns/$defs/GraphProvenanceKind","method_result:query_system_graph_edges#/methods/query_system_graph_edges/returns/$defs/GraphProvenanceKind","method_result:query_system_graph_nodes#/methods/query_system_graph_nodes/returns/$defs/GraphProvenanceKind","method_result:refresh_system_graph#/methods/refresh_system_graph/returns/$defs/GraphProvenanceKind","method_result:replace_system_graph#/methods/replace_system_graph/returns/$defs/GraphProvenanceKind","method_result:system_graph_status#/methods/system_graph_status/returns/$defs/GraphProvenanceKind","method_result:traverse_system_graph#/methods/traverse_system_graph/returns/$defs/GraphProvenanceKind"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",60,"contents"],"restricted":"unresolved","targets":["method_input:replace_system_graph#/methods/replace_system_graph/args/$defs/GraphSnapshot"]},
{"run":0,"secret":["no",60,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_input:replace_system_graph#/methods/replace_system_graph/args/$defs/GraphSnapshot/additionalProperties"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",60,"contents"],"restricted":"unresolved","targets":["method_input:replace_system_graph#/methods/replace_system_graph/args/$defs/GraphSnapshot/properties/edges"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",70,"contents"],"restricted":"unresolved","targets":["method_input:replace_system_graph#/methods/replace_system_graph/args/$defs/GraphSnapshot/properties/edges/items"]},
{"run":0,"category":0,"type":[6,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:replace_system_graph#/methods/replace_system_graph/args/$defs/GraphSnapshot/properties/format_version"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:replace_system_graph#/methods/replace_system_graph/args/$defs/GraphSnapshot/properties/namespace"]},
{"run":0,"secret":["unresolved",50,"contents"],"personal":["unresolved",130,"contents"],"restricted":"unresolved","targets":["method_input:replace_system_graph#/methods/replace_system_graph/args/$defs/GraphSnapshot/properties/nodes"]},
{"run":0,"secret":["unresolved",90,"contents"],"personal":["unresolved",90,"contents"],"restricted":"unresolved","targets":["method_input:replace_system_graph#/methods/replace_system_graph/args/$defs/GraphSnapshot/properties/nodes/items"]},
{"run":0,"secret":["unresolved",30,"contents"],"personal":["unresolved",90,"contents"],"restricted":"unresolved","targets":["method_input:replace_system_graph#/methods/replace_system_graph/args/$defs/GraphSnapshot/properties/provenance"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_input:replace_system_graph#/methods/replace_system_graph/args/additionalProperties"]},
{"run":0,"category":0,"type":[6,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:replace_system_graph#/methods/replace_system_graph/args/properties/expected_revision"]},
{"run":0,"secret":["unresolved",110,"contents"],"personal":["unresolved",90,"contents"],"restricted":"unresolved","targets":["method_input:replace_system_graph#/methods/replace_system_graph/args/properties/snapshot"]},
{"run":0,"secret":["no",250,"contents"],"personal":["no",110,"contents"],"restricted":"no","targets":["method_input:restore#/methods/restore/args"]},
{"run":0,"secret":["no",40,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_input:restore#/methods/restore/args/additionalProperties"]},
{"run":0,"category":0,"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:restore#/methods/restore/args/properties/path"]},
{"run":0,"secret":["no",70,"contents"],"personal":["no",70,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:run_query#/methods/run_query/args"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_input:run_query#/methods/run_query/args/additionalProperties"]},
{"run":0,"secret":["unresolved",70,"contents"],"personal":["unresolved",90,"contents"],"restricted":"unresolved","targets":["method_input:run_query#/methods/run_query/args/properties/params"]},
{"run":0,"secret":["no",90,"model"],"personal":["no",80,"model"],"restricted":"unresolved","targets":["method_input:run_query#/methods/run_query/args/properties/params/additionalProperties"]},
{"run":0,"category":6,"type":[10,980],"secret":["no",30,"model"],"personal":["no",60,"model"],"restricted":"yes","reasons":[0],"targets":["method_input:run_query#/methods/run_query/args/properties/query"]},
{"run":0,"secret":["no",40,"contents"],"personal":["no",50,"contents"],"restricted":"no","targets":["method_input:system_graph_status#/methods/system_graph_status/args"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_input:system_graph_status#/methods/system_graph_status/args/additionalProperties"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:system_graph_status#/methods/system_graph_status/args/properties/namespace"]},
{"run":0,"secret":["no",80,"contents"],"personal":["no",90,"contents"],"restricted":"no","targets":["method_input:traverse_system_graph#/methods/traverse_system_graph/args"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_input:traverse_system_graph#/methods/traverse_system_graph/args/additionalProperties"]},
{"run":0,"category":3,"type":[3,1000],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_input:traverse_system_graph#/methods/traverse_system_graph/args/properties/direction"]},
{"run":0,"category":2,"type":[5,910],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:traverse_system_graph#/methods/traverse_system_graph/args/properties/max_depth"]},
{"run":0,"category":2,"type":[5,890],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:traverse_system_graph#/methods/traverse_system_graph/args/properties/max_edges"]},
{"run":0,"category":2,"type":[5,870],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:traverse_system_graph#/methods/traverse_system_graph/args/properties/max_nodes"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:traverse_system_graph#/methods/traverse_system_graph/args/properties/namespace"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_input:traverse_system_graph#/methods/traverse_system_graph/args/properties/relations"]},
{"run":0,"category":3,"secret":["no",10,"model"],"personal":["no",40,"model"],"restricted":"no","targets":["method_input:traverse_system_graph#/methods/traverse_system_graph/args/properties/relations/items"]},
{"run":0,"category":0,"type":[6,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:traverse_system_graph#/methods/traverse_system_graph/args/properties/revision"]},
{"run":0,"category":0,"type":[4,840],"secret":["no",20,"model"],"personal":["no",40,"model"],"restricted":"no","targets":["method_input:traverse_system_graph#/methods/traverse_system_graph/args/properties/start"]},
{"run":0,"secret":["no",300,"contents"],"personal":["no",70,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:backup#/methods/backup/returns"]},
{"run":0,"category":7,"type":[11,860],"secret":["no",160,"panel"],"personal":["no",20,"panel"],"restricted":"yes","reasons":[0],"targets":["method_result:backup#/methods/backup/returns/properties/archive"]},
{"run":0,"category":8,"type":[12,810],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:backup#/methods/backup/returns/properties/bytes"]},
{"run":0,"category":3,"type":[3,940],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:backup#/methods/backup/returns/properties/format"]},
{"run":0,"secret":["no",50,"contents"],"personal":["no",140,"contents"],"restricted":"no","targets":["method_result:backup#/methods/backup/returns/properties/relations"]},
{"run":0,"category":0,"secret":["no",50,"model"],"personal":["no",140,"model"],"restricted":"no","targets":["method_result:backup#/methods/backup/returns/properties/relations/items"]},
{"run":0,"category":2,"type":[13,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:backup#/methods/backup/returns/properties/rows"]},
{"run":0,"category":9,"secret":["no",20,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_result:backup#/methods/backup/returns/properties/scope"]},
{"run":0,"category":0,"type":[14,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:backup#/methods/backup/returns/properties/sha256"]},
{"run":0,"secret":["unresolved",40,"contents"],"personal":["unresolved",250,"contents"],"restricted":"unresolved","targets":["method_result:describe_relation#/methods/describe_relation/returns"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:describe_relation#/methods/describe_relation/returns/$defs/ColumnDescription"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:describe_relation#/methods/describe_relation/returns/$defs/ColumnDescription/additionalProperties"]},
{"run":0,"category":0,"type":[0,980],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:describe_relation#/methods/describe_relation/returns/$defs/ColumnDescription/properties/column"]},
{"run":0,"category":3,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:describe_relation#/methods/describe_relation/returns/$defs/ColumnDescription/properties/has_default"]},
{"run":0,"category":3,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:describe_relation#/methods/describe_relation/returns/$defs/ColumnDescription/properties/index"]},
{"run":0,"category":3,"secret":["no",0,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:describe_relation#/methods/describe_relation/returns/$defs/ColumnDescription/properties/is_key"]},
{"run":0,"category":3,"type":[3,770],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:describe_relation#/methods/describe_relation/returns/$defs/ColumnDescription/properties/type"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",0,"contents"],"restricted":"unresolved","targets":["method_result:describe_relation#/methods/describe_relation/returns/$defs/IndexDescription"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:describe_relation#/methods/describe_relation/returns/$defs/IndexDescription/additionalProperties"]},
{"run":0,"secret":["no",50,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["method_result:describe_relation#/methods/describe_relation/returns/$defs/IndexDescription/properties/config"]},
{"run":0,"category":0,"type":[0,980],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:describe_relation#/methods/describe_relation/returns/$defs/IndexDescription/properties/name"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:describe_relation#/methods/describe_relation/returns/$defs/IndexDescription/properties/relations"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",50,"model"],"restricted":"no","targets":["method_result:describe_relation#/methods/describe_relation/returns/$defs/IndexDescription/properties/relations/items"]},
{"run":0,"category":3,"type":[3,980],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:describe_relation#/methods/describe_relation/returns/$defs/IndexDescription/properties/type"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:describe_relation#/methods/describe_relation/returns/$defs/RelationSummary","method_result:list_relations#/methods/list_relations/returns/$defs/RelationSummary"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",90,"schema"],"restricted":"no","targets":["method_result:describe_relation#/methods/describe_relation/returns/$defs/RelationSummary/additionalProperties","method_result:list_relations#/methods/list_relations/returns/$defs/RelationSummary/additionalProperties"]},
{"run":0,"category":9,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:describe_relation#/methods/describe_relation/returns/$defs/RelationSummary/properties/access_level","method_result:list_relations#/methods/list_relations/returns/$defs/RelationSummary/properties/access_level"]},
{"run":0,"category":2,"type":[13,970],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:describe_relation#/methods/describe_relation/returns/$defs/RelationSummary/properties/arity","method_result:list_relations#/methods/list_relations/returns/$defs/RelationSummary/properties/arity"]},
{"run":0,"category":1,"type":[8,980],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:describe_relation#/methods/describe_relation/returns/$defs/RelationSummary/properties/description","method_result:list_relations#/methods/list_relations/returns/$defs/RelationSummary/properties/description"]},
{"run":0,"category":2,"type":[13,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:describe_relation#/methods/describe_relation/returns/$defs/RelationSummary/properties/n_keys","method_result:list_relations#/methods/list_relations/returns/$defs/RelationSummary/properties/n_keys"]},
{"run":0,"category":2,"type":[13,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:describe_relation#/methods/describe_relation/returns/$defs/RelationSummary/properties/n_non_keys","method_result:list_relations#/methods/list_relations/returns/$defs/RelationSummary/properties/n_non_keys"]},
{"run":0,"category":2,"type":[13,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:describe_relation#/methods/describe_relation/returns/$defs/RelationSummary/properties/n_put_triggers","method_result:list_relations#/methods/list_relations/returns/$defs/RelationSummary/properties/n_put_triggers"]},
{"run":0,"category":2,"type":[13,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:describe_relation#/methods/describe_relation/returns/$defs/RelationSummary/properties/n_replace_triggers","method_result:list_relations#/methods/list_relations/returns/$defs/RelationSummary/properties/n_replace_triggers"]},
{"run":0,"category":2,"type":[13,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:describe_relation#/methods/describe_relation/returns/$defs/RelationSummary/properties/n_rm_triggers","method_result:list_relations#/methods/list_relations/returns/$defs/RelationSummary/properties/n_rm_triggers"]},
{"run":0,"category":0,"type":[0,990],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:describe_relation#/methods/describe_relation/returns/$defs/RelationSummary/properties/name","method_result:list_relations#/methods/list_relations/returns/$defs/RelationSummary/properties/name"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:describe_relation#/methods/describe_relation/returns/$defs/TriggerDescription"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_result:describe_relation#/methods/describe_relation/returns/$defs/TriggerDescription/additionalProperties"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:describe_relation#/methods/describe_relation/returns/$defs/TriggerDescription/properties/idx"]},
{"run":0,"category":1,"type":[1,700],"secret":["no",20,"model"],"personal":["no",80,"model"],"restricted":"no","targets":["method_result:describe_relation#/methods/describe_relation/returns/$defs/TriggerDescription/properties/trigger"]},
{"run":0,"category":3,"type":[3,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:describe_relation#/methods/describe_relation/returns/$defs/TriggerDescription/properties/type"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",70,"schema"],"restricted":"no","targets":["method_result:describe_relation#/methods/describe_relation/returns/additionalProperties"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:describe_relation#/methods/describe_relation/returns/properties/columns"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:describe_relation#/methods/describe_relation/returns/properties/columns/items"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",20,"contents"],"restricted":"unresolved","targets":["method_result:describe_relation#/methods/describe_relation/returns/properties/indices"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",20,"contents"],"restricted":"unresolved","targets":["method_result:describe_relation#/methods/describe_relation/returns/properties/indices/items"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:describe_relation#/methods/describe_relation/returns/properties/relation"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_result:describe_relation#/methods/describe_relation/returns/properties/triggers"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_result:describe_relation#/methods/describe_relation/returns/properties/triggers/items"]},
{"run":0,"secret":["unresolved",80,"contents"],"personal":["unresolved",360,"contents"],"restricted":"unresolved","targets":["method_result:export_relations#/methods/export_relations/returns"]},
{"run":0,"secret":["unresolved",110,"contents"],"personal":["unresolved",260,"contents"],"restricted":"unresolved","targets":["method_result:export_relations#/methods/export_relations/returns/properties/data"]},
{"run":0,"secret":["unresolved",40,"contents"],"personal":["unresolved",180,"contents"],"restricted":"unresolved","targets":["method_result:export_relations#/methods/export_relations/returns/properties/data/additionalProperties"]},
{"run":0,"category":3,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:export_relations#/methods/export_relations/returns/properties/encoding"]},
{"run":0,"secret":["unresolved",40,"contents"],"personal":["unresolved",210,"contents"],"restricted":"unresolved","targets":["method_result:import_relations#/methods/import_relations/returns"]},
{"run":0,"category":3,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:import_relations#/methods/import_relations/returns/properties/committed"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",120,"contents"],"restricted":"no","targets":["method_result:import_relations#/methods/import_relations/returns/properties/relations"]},
{"run":0,"category":0,"secret":["no",50,"model"],"personal":["no",150,"model"],"restricted":"no","targets":["method_result:import_relations#/methods/import_relations/returns/properties/relations/items"]},
{"run":0,"category":2,"type":[13,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:import_relations#/methods/import_relations/returns/properties/rows"]},
{"run":0,"category":10,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:import_relations#/methods/import_relations/returns/properties/triggers_enabled"]},
{"run":0,"secret":["unresolved",70,"contents"],"personal":["unresolved",300,"contents"],"restricted":"unresolved","targets":["method_result:list_relations#/methods/list_relations/returns"]},
{"run":0,"secret":["unresolved",30,"contents"],"personal":["unresolved",260,"contents"],"restricted":"unresolved","targets":["method_result:list_relations#/methods/list_relations/returns/properties/relations"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",240,"contents"],"restricted":"unresolved","targets":["method_result:list_relations#/methods/list_relations/returns/properties/relations/items"]},
{"run":0,"secret":["unresolved",40,"contents"],"personal":["unresolved",30,"contents"],"restricted":"unresolved","targets":["method_result:list_system_graphs#/methods/list_system_graphs/returns"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",20,"contents"],"restricted":"unresolved","targets":["method_result:list_system_graphs#/methods/list_system_graphs/returns/$defs/GraphSnapshotReceipt","method_result:query_system_graph_edges#/methods/query_system_graph_edges/returns/$defs/GraphSnapshotReceipt","method_result:query_system_graph_nodes#/methods/query_system_graph_nodes/returns/$defs/GraphSnapshotReceipt","method_result:system_graph_status#/methods/system_graph_status/returns/$defs/GraphSnapshotReceipt","method_result:traverse_system_graph#/methods/traverse_system_graph/returns/$defs/GraphSnapshotReceipt"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_result:list_system_graphs#/methods/list_system_graphs/returns/$defs/GraphSnapshotReceipt/additionalProperties","method_result:query_system_graph_edges#/methods/query_system_graph_edges/returns/$defs/GraphSnapshotReceipt/additionalProperties","method_result:query_system_graph_nodes#/methods/query_system_graph_nodes/returns/$defs/GraphSnapshotReceipt/additionalProperties","method_result:system_graph_status#/methods/system_graph_status/returns/$defs/GraphSnapshotReceipt/additionalProperties","method_result:traverse_system_graph#/methods/traverse_system_graph/returns/$defs/GraphSnapshotReceipt/additionalProperties"]},
{"run":0,"category":0,"type":[14,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:list_system_graphs#/methods/list_system_graphs/returns/$defs/GraphSnapshotReceipt/properties/digest","method_result:query_system_graph_edges#/methods/query_system_graph_edges/returns/$defs/GraphSnapshotReceipt/properties/digest","method_result:query_system_graph_nodes#/methods/query_system_graph_nodes/returns/$defs/GraphSnapshotReceipt/properties/digest","method_result:system_graph_status#/methods/system_graph_status/returns/$defs/GraphSnapshotReceipt/properties/digest","method_result:traverse_system_graph#/methods/traverse_system_graph/returns/$defs/GraphSnapshotReceipt/properties/digest"]},
{"run":0,"category":2,"type":[13,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:list_system_graphs#/methods/list_system_graphs/returns/$defs/GraphSnapshotReceipt/properties/edge_count","method_result:query_system_graph_edges#/methods/query_system_graph_edges/returns/$defs/GraphSnapshotReceipt/properties/edge_count","method_result:query_system_graph_nodes#/methods/query_system_graph_nodes/returns/$defs/GraphSnapshotReceipt/properties/edge_count","method_result:system_graph_status#/methods/system_graph_status/returns/$defs/GraphSnapshotReceipt/properties/edge_count","method_result:traverse_system_graph#/methods/traverse_system_graph/returns/$defs/GraphSnapshotReceipt/properties/edge_count"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:list_system_graphs#/methods/list_system_graphs/returns/$defs/GraphSnapshotReceipt/properties/namespace","method_result:query_system_graph_edges#/methods/query_system_graph_edges/returns/$defs/GraphSnapshotReceipt/properties/namespace","method_result:query_system_graph_nodes#/methods/query_system_graph_nodes/returns/$defs/GraphSnapshotReceipt/properties/namespace","method_result:system_graph_status#/methods/system_graph_status/returns/$defs/GraphSnapshotReceipt/properties/namespace","method_result:traverse_system_graph#/methods/traverse_system_graph/returns/$defs/GraphSnapshotReceipt/properties/namespace"]},
{"run":0,"category":2,"type":[13,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:list_system_graphs#/methods/list_system_graphs/returns/$defs/GraphSnapshotReceipt/properties/node_count","method_result:query_system_graph_edges#/methods/query_system_graph_edges/returns/$defs/GraphSnapshotReceipt/properties/node_count","method_result:query_system_graph_nodes#/methods/query_system_graph_nodes/returns/$defs/GraphSnapshotReceipt/properties/node_count","method_result:system_graph_status#/methods/system_graph_status/returns/$defs/GraphSnapshotReceipt/properties/node_count","method_result:traverse_system_graph#/methods/traverse_system_graph/returns/$defs/GraphSnapshotReceipt/properties/node_count"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",70,"contents"],"restricted":"unresolved","targets":["method_result:list_system_graphs#/methods/list_system_graphs/returns/$defs/GraphSnapshotReceipt/properties/provenance","method_result:query_system_graph_edges#/methods/query_system_graph_edges/returns/$defs/GraphSnapshotReceipt/properties/provenance","method_result:query_system_graph_nodes#/methods/query_system_graph_nodes/returns/$defs/GraphSnapshotReceipt/properties/provenance","method_result:system_graph_status#/methods/system_graph_status/returns/$defs/GraphSnapshotReceipt/properties/provenance","method_result:traverse_system_graph#/methods/traverse_system_graph/returns/$defs/GraphSnapshotReceipt/properties/provenance"]},
{"run":0,"category":0,"type":[6,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:list_system_graphs#/methods/list_system_graphs/returns/$defs/GraphSnapshotReceipt/properties/revision","method_result:query_system_graph_edges#/methods/query_system_graph_edges/returns/$defs/GraphSnapshotReceipt/properties/revision","method_result:query_system_graph_nodes#/methods/query_system_graph_nodes/returns/$defs/GraphSnapshotReceipt/properties/revision","method_result:system_graph_status#/methods/system_graph_status/returns/$defs/GraphSnapshotReceipt/properties/revision","method_result:traverse_system_graph#/methods/traverse_system_graph/returns/$defs/GraphSnapshotReceipt/properties/revision"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:list_system_graphs#/methods/list_system_graphs/returns/additionalProperties"]},
{"run":0,"category":0,"type":[2,950],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:list_system_graphs#/methods/list_system_graphs/returns/properties/next_after_namespace"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",30,"contents"],"restricted":"unresolved","targets":["method_result:list_system_graphs#/methods/list_system_graphs/returns/properties/snapshots"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",20,"contents"],"restricted":"unresolved","targets":["method_result:list_system_graphs#/methods/list_system_graphs/returns/properties/snapshots/items"]},
{"run":0,"secret":["unresolved",60,"contents"],"personal":["unresolved",80,"contents"],"restricted":"unresolved","targets":["method_result:query_system_graph_edges#/methods/query_system_graph_edges/returns"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:query_system_graph_edges#/methods/query_system_graph_edges/returns/additionalProperties"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",90,"contents"],"restricted":"unresolved","targets":["method_result:query_system_graph_edges#/methods/query_system_graph_edges/returns/properties/edges"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",90,"contents"],"restricted":"unresolved","targets":["method_result:query_system_graph_edges#/methods/query_system_graph_edges/returns/properties/edges/items"]},
{"run":0,"category":0,"type":[2,1000],"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:query_system_graph_edges#/methods/query_system_graph_edges/returns/properties/next_after"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_result:query_system_graph_edges#/methods/query_system_graph_edges/returns/properties/next_after/anyOf/0"]},
{"run":0,"category":0,"type":[2,880],"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:query_system_graph_edges#/methods/query_system_graph_edges/returns/properties/next_after/anyOf/1"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",20,"contents"],"restricted":"unresolved","targets":["method_result:query_system_graph_edges#/methods/query_system_graph_edges/returns/properties/snapshot"]},
{"run":0,"secret":["unresolved",70,"contents"],"personal":["unresolved",160,"contents"],"restricted":"unresolved","targets":["method_result:query_system_graph_nodes#/methods/query_system_graph_nodes/returns"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",60,"schema"],"restricted":"no","targets":["method_result:query_system_graph_nodes#/methods/query_system_graph_nodes/returns/additionalProperties"]},
{"run":0,"category":0,"type":[2,950],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:query_system_graph_nodes#/methods/query_system_graph_nodes/returns/properties/next_after_id"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",100,"contents"],"restricted":"unresolved","targets":["method_result:query_system_graph_nodes#/methods/query_system_graph_nodes/returns/properties/nodes"]},
{"run":0,"secret":["unresolved",40,"contents"],"personal":["unresolved",140,"contents"],"restricted":"unresolved","targets":["method_result:query_system_graph_nodes#/methods/query_system_graph_nodes/returns/properties/nodes/items"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",20,"contents"],"restricted":"unresolved","targets":["method_result:query_system_graph_nodes#/methods/query_system_graph_nodes/returns/properties/snapshot"]},
{"run":0,"secret":["unresolved",60,"contents"],"personal":["unresolved",80,"contents"],"restricted":"unresolved","targets":["method_result:refresh_system_graph#/methods/refresh_system_graph/returns"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:refresh_system_graph#/methods/refresh_system_graph/returns/additionalProperties"]},
{"run":0,"category":0,"type":[14,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:refresh_system_graph#/methods/refresh_system_graph/returns/properties/digest"]},
{"run":0,"category":2,"type":[13,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:refresh_system_graph#/methods/refresh_system_graph/returns/properties/edge_count"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:refresh_system_graph#/methods/refresh_system_graph/returns/properties/namespace"]},
{"run":0,"category":2,"type":[13,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:refresh_system_graph#/methods/refresh_system_graph/returns/properties/node_count"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",50,"contents"],"restricted":"unresolved","targets":["method_result:refresh_system_graph#/methods/refresh_system_graph/returns/properties/provenance"]},
{"run":0,"category":0,"type":[6,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:refresh_system_graph#/methods/refresh_system_graph/returns/properties/revision"]},
{"run":0,"secret":["unresolved",70,"contents"],"personal":["unresolved",100,"contents"],"restricted":"unresolved","targets":["method_result:replace_system_graph#/methods/replace_system_graph/returns"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_result:replace_system_graph#/methods/replace_system_graph/returns/additionalProperties"]},
{"run":0,"category":0,"type":[14,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:replace_system_graph#/methods/replace_system_graph/returns/properties/digest"]},
{"run":0,"category":2,"type":[13,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:replace_system_graph#/methods/replace_system_graph/returns/properties/edge_count"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:replace_system_graph#/methods/replace_system_graph/returns/properties/namespace"]},
{"run":0,"category":2,"type":[13,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:replace_system_graph#/methods/replace_system_graph/returns/properties/node_count"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",80,"contents"],"restricted":"unresolved","targets":["method_result:replace_system_graph#/methods/replace_system_graph/returns/properties/provenance"]},
{"run":0,"category":0,"type":[6,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:replace_system_graph#/methods/replace_system_graph/returns/properties/revision"]},
{"run":0,"secret":["no",170,"contents"],"personal":["no",170,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:restore#/methods/restore/returns"]},
{"run":0,"category":7,"type":[11,940],"secret":["no",90,"model"],"personal":["no",10,"model"],"restricted":"yes","reasons":[0],"targets":["method_result:restore#/methods/restore/returns/properties/archive"]},
{"run":0,"category":3,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:restore#/methods/restore/returns/properties/atomic"]},
{"run":0,"category":3,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:restore#/methods/restore/returns/properties/committed"]},
{"run":0,"category":3,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:restore#/methods/restore/returns/properties/durability"]},
{"run":0,"secret":["no",40,"contents"],"personal":["no",120,"contents"],"restricted":"no","targets":["method_result:restore#/methods/restore/returns/properties/relations"]},
{"run":0,"category":0,"secret":["no",60,"model"],"personal":["no",190,"model"],"restricted":"no","targets":["method_result:restore#/methods/restore/returns/properties/relations/items"]},
{"run":0,"category":2,"type":[13,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:restore#/methods/restore/returns/properties/rows"]},
{"run":0,"category":0,"type":[14,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:restore#/methods/restore/returns/properties/sha256"]},
{"run":0,"secret":["unresolved",80,"contents"],"personal":["unresolved",130,"contents"],"restricted":"unresolved","targets":["method_result:run_query#/methods/run_query/returns"]},
{"run":0,"secret":["unresolved",80,"contents"],"personal":["unresolved",210,"contents"],"restricted":"unresolved","targets":["method_result:run_query#/methods/run_query/returns/properties/results"]},
{"run":0,"secret":["unresolved",100,"contents"],"personal":["unresolved",260,"contents"],"restricted":"unresolved","targets":["method_result:run_query#/methods/run_query/returns/properties/results/items"]},
{"run":0,"secret":["unresolved",50,"contents"],"personal":["unresolved",30,"contents"],"restricted":"unresolved","targets":["method_result:system_graph_status#/methods/system_graph_status/returns"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:system_graph_status#/methods/system_graph_status/returns/additionalProperties"]},
{"run":0,"secret":["unresolved",30,"contents"],"personal":["unresolved",30,"contents"],"restricted":"unresolved","targets":["method_result:system_graph_status#/methods/system_graph_status/returns/properties/snapshot"]},
{"run":0,"secret":["unresolved",30,"contents"],"personal":["unresolved",30,"contents"],"restricted":"unresolved","targets":["method_result:system_graph_status#/methods/system_graph_status/returns/properties/snapshot/anyOf/0"]},
{"run":0,"category":4,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:system_graph_status#/methods/system_graph_status/returns/properties/snapshot/anyOf/1"]},
{"run":0,"secret":["unresolved",100,"contents"],"personal":["unresolved",180,"contents"],"restricted":"unresolved","targets":["method_result:traverse_system_graph#/methods/traverse_system_graph/returns"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_result:traverse_system_graph#/methods/traverse_system_graph/returns/$defs/GraphReachedNode"]},
{"run":0,"secret":["no",40,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_result:traverse_system_graph#/methods/traverse_system_graph/returns/$defs/GraphReachedNode/additionalProperties"]},
{"run":0,"category":2,"type":[13,910],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:traverse_system_graph#/methods/traverse_system_graph/returns/$defs/GraphReachedNode/properties/depth"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",40,"model"],"restricted":"no","targets":["method_result:traverse_system_graph#/methods/traverse_system_graph/returns/$defs/GraphReachedNode/properties/id"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",50,"schema"],"restricted":"no","targets":["method_result:traverse_system_graph#/methods/traverse_system_graph/returns/additionalProperties"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",70,"contents"],"restricted":"unresolved","targets":["method_result:traverse_system_graph#/methods/traverse_system_graph/returns/properties/edges"]},
{"run":0,"secret":["unresolved",30,"contents"],"personal":["unresolved",30,"contents"],"restricted":"unresolved","targets":["method_result:traverse_system_graph#/methods/traverse_system_graph/returns/properties/edges/items"]},
{"run":0,"secret":["no",40,"contents"],"personal":["no",150,"contents"],"restricted":"no","targets":["method_result:traverse_system_graph#/methods/traverse_system_graph/returns/properties/nodes"]},
{"run":0,"secret":["no",50,"contents"],"personal":["no",110,"contents"],"restricted":"no","targets":["method_result:traverse_system_graph#/methods/traverse_system_graph/returns/properties/nodes/items"]},
{"run":0,"secret":["unresolved",30,"contents"],"personal":["unresolved",30,"contents"],"restricted":"unresolved","targets":["method_result:traverse_system_graph#/methods/traverse_system_graph/returns/properties/snapshot"]},
{"run":0,"category":3,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:traverse_system_graph#/methods/traverse_system_graph/returns/properties/truncated"]},
{"run":0,"category":1,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:traverse_system_graph#/methods/traverse_system_graph/returns/properties/truncation_reasons"]},
{"run":0,"category":1,"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:traverse_system_graph#/methods/traverse_system_graph/returns/properties/truncation_reasons/items"]},
{"run":0,"category":3,"type":[3,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/engine"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["state#/fields/hnsw_indices"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["state#/fields/hnsw_indices/field_type/array"]},
{"run":0,"category":2,"type":[13,800],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/hnsw_indices/field_type/array/object/dim"]},
{"run":0,"category":3,"type":[3,990],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/hnsw_indices/field_type/array/object/distance"]},
{"run":0,"category":3,"type":[3,900],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/hnsw_indices/field_type/array/object/dtype"]},
{"run":0,"category":2,"type":[13,930],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/hnsw_indices/field_type/array/object/ef_construction"]},
{"run":0,"category":2,"type":[13,920],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/hnsw_indices/field_type/array/object/ef_search"]},
{"run":0,"category":2,"type":[13,860],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/hnsw_indices/field_type/array/object/m"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/hnsw_indices/field_type/array/object/name"]},
{"run":0,"category":3,"type":[3,740],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/hnsw_indices/field_type/array/object/relation"]},
{"run":0,"category":0,"type":[0,830],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/hnsw_indices/field_type/array/object/vector_column"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["state#/fields/indices"]},
{"run":0,"secret":["no",50,"contents"],"personal":["no",60,"contents"],"restricted":"no","targets":["state#/fields/indices/field_type/array"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["state#/fields/indices/field_type/array/object/columns"]},
{"run":0,"category":1,"secret":["no",30,"model"],"personal":["no",70,"model"],"restricted":"no","targets":["state#/fields/indices/field_type/array/object/columns/field_type/array"]},
{"run":0,"category":0,"type":[0,970],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/indices/field_type/array/object/name"]},
{"run":0,"category":3,"type":[3,970],"secret":["no",10,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["state#/fields/indices/field_type/array/object/relation"]},
{"run":0,"category":11,"type":[15,990],"secret":["no",30,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/path"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["state#/fields/relations"]},
{"run":0,"secret":["unresolved",30,"contents"],"personal":["unresolved",250,"contents"],"restricted":"unresolved","targets":["state#/fields/relations/field_type/array"]},
{"run":0,"category":9,"type":[16,740],"secret":["no",20,"model"],"personal":["no",60,"model"],"restricted":"no","targets":["state#/fields/relations/field_type/array/object/access_level"]},
{"run":0,"category":1,"type":[8,950],"secret":["no",10,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["state#/fields/relations/field_type/array/object/description"]},
{"run":0,"category":0,"secret":["no",110,"contents"],"personal":["no",130,"contents"],"restricted":"no","targets":["state#/fields/relations/field_type/array/object/keys"]},
{"run":0,"secret":["no",80,"contents"],"personal":["no",140,"contents"],"restricted":"no","targets":["state#/fields/relations/field_type/array/object/keys/field_type/array"]},
{"run":0,"category":1,"type":[1,850],"secret":["no",30,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/relations/field_type/array/object/keys/field_type/array/object/default","state#/fields/relations/field_type/array/object/values/field_type/array/object/default"]},
{"run":0,"category":1,"type":[8,940],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/relations/field_type/array/object/keys/field_type/array/object/description","state#/fields/relations/field_type/array/object/values/field_type/array/object/description"]},
{"run":0,"category":3,"type":[3,750],"secret":["no",0,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["state#/fields/relations/field_type/array/object/keys/field_type/array/object/is_key","state#/fields/relations/field_type/array/object/values/field_type/array/object/is_key"]},
{"run":0,"category":0,"type":[0,930],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/relations/field_type/array/object/keys/field_type/array/object/name","state#/fields/relations/field_type/array/object/values/field_type/array/object/name"]},
{"run":0,"category":3,"type":[3,790],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/relations/field_type/array/object/keys/field_type/array/object/type"]},
{"run":0,"category":0,"type":[0,950],"secret":["no",10,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["state#/fields/relations/field_type/array/object/name"]},
{"run":0,"category":2,"type":[13,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/relations/field_type/array/object/row_count"]},
{"run":0,"secret":["unresolved",160,"contents"],"personal":["unresolved",190,"contents"],"restricted":"unresolved","targets":["state#/fields/relations/field_type/array/object/values"]},
{"run":0,"secret":["unresolved",70,"contents"],"personal":["unresolved",250,"contents"],"restricted":"unresolved","targets":["state#/fields/relations/field_type/array/object/values/field_type/array"]},
{"run":0,"category":3,"type":[3,880],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/relations/field_type/array/object/values/field_type/array/object/type"]},
{"run":0,"category":2,"type":[13,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/running_queries"]},
{"run":0,"category":0,"type":[17,940],"secret":["no",70,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/source_locator"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/source_system"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",10,"contents"],"restricted":"yes","reasons":[0],"targets":["state#/fields/triggers"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",50,"contents"],"restricted":"yes","reasons":[0],"targets":["state#/fields/triggers/field_type/array"]},
{"run":0,"category":3,"type":[3,760],"secret":["no",10,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["state#/fields/triggers/field_type/array/object/event"]},
{"run":0,"category":6,"type":[10,980],"secret":["no",20,"model"],"personal":["no",210,"model"],"restricted":"yes","reasons":[0],"targets":["state#/fields/triggers/field_type/array/object/query"]},
{"run":0,"category":3,"type":[3,930],"secret":["no",10,"model"],"personal":["no",100,"model"],"restricted":"no","targets":["state#/fields/triggers/field_type/array/object/relation"]},
{"run":0,"category":0,"type":[6,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/version"]}
]}"####,
    }
}
// End source-owned Jev field context.
