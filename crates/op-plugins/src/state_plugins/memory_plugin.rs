use super::plugin_scaffold_helpers::{EmptyInput, method_decl_from_schemars_with_output};
use anyhow::Result;
use async_trait::async_trait;
use op_state::{ApplyResult, Checkpoint, DiffMetadata, PluginCapabilities, StateDiff, StatePlugin};
use op_state_store::{CapabilityDecl, PluginSchema, SideEffect};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use simd_json::OwnedValue as Value;

/// Public plugin state contains only durable-backend semantics. Private memory
/// contents remain in Cozo and are returned only by context-scoped methods.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[schemars(extend("x-oscal-category" = "data"))]
pub struct MemoryState {
    pub backend: String,
    pub isolation: String,
}

pub struct MemoryPlugin;

impl Default for MemoryPlugin {
    fn default() -> Self {
        Self
    }
}

impl MemoryPlugin {
    pub fn new() -> Self {
        Self
    }

    pub(crate) fn current_state() -> MemoryState {
        MemoryState {
            backend: "cozo".to_string(),
            isolation: "principal_session".to_string(),
        }
    }
}

#[async_trait]
impl StatePlugin for MemoryPlugin {
    fn name(&self) -> &str {
        "memory"
    }

    fn version(&self) -> &str {
        "2.0.0"
    }

    fn schema(&self) -> Option<PluginSchema> {
        Some(memory_schema().subsidiary(|capability| {
            matches!(
                capability,
                "memory.entry.create"
                    | "memory.entry.delete"
                    | "memory.entry.read"
                    | "memory.entry.write"
                    | "memory.memory.compact"
                    | "memory.namespace.clear"
                    | "memory.namespace.create"
                    | "memory.namespace.delete"
                    | "memory.namespace.read"
                    | "memory.stats.read"
            )
        }))
    }

    async fn calculate_diff(&self, _current: &Value, _desired: &Value) -> Result<StateDiff> {
        Ok(StateDiff {
            plugin: self.name().to_string(),
            actions: Vec::new(),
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
            state_snapshot: simd_json::serde::to_owned_value(Self::current_state())?,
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

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
pub struct NamespaceInfo {
    pub id: String,
    pub name: String,
    /// `None` means unbounded. Zero is rejected at creation.
    pub max_entries: Option<u64>,
    pub read_only: bool,
    pub entry_count: u64,
    pub config: JsonValue,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
pub struct EntryInfo {
    pub id: String,
    pub namespace: String,
    pub key: String,
    pub value: JsonValue,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateNamespaceInput {
    pub name: String,
    #[serde(default)]
    pub max_entries: Option<u64>,
    #[serde(default)]
    pub read_only: bool,
    #[serde(default)]
    pub config: JsonValue,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct CreateNamespaceOutput {
    pub namespace: NamespaceInfo,
    pub created: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DeleteNamespaceInput {
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DeleteNamespaceOutput {
    pub deleted: bool,
    pub deleted_entries: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct QueryNamespaceInput {
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct QueryNamespaceOutput {
    pub namespace: Option<NamespaceInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct InsertEntryInput {
    pub namespace: String,
    pub key: String,
    pub value: JsonValue,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct InsertEntryOutput {
    pub entry: EntryInfo,
    pub entry_count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateEntryInput {
    pub namespace: String,
    pub key: String,
    pub value: JsonValue,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct UpdateEntryOutput {
    pub entry: EntryInfo,
    pub previous_value: JsonValue,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetEntryInput {
    pub namespace: String,
    pub key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct GetEntryOutput {
    pub entry: Option<EntryInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DeleteEntryInput {
    pub namespace: String,
    pub key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DeleteEntryOutput {
    pub deleted_entry_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ClearNamespaceInput {
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ClearNamespaceOutput {
    pub deleted_entries: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct NamespaceStats {
    pub name: String,
    pub entries: u64,
    pub max_entries: Option<u64>,
    pub read_only: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct GetStatsOutput {
    pub total_namespaces: u64,
    pub total_entries: u64,
    pub namespaces: Vec<NamespaceStats>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct CompactOutput {
    pub scope: String,
    pub compacted_at: String,
    /// Cozo does not report a reclaimed-byte delta.
    pub reclaimed_bytes: Option<u64>,
}

pub(crate) fn memory_schema() -> PluginSchema {
    let root = serde_json::to_value(schemars::schema_for!(MemoryState))
        .expect("schemars schema serializes to JSON");
    let mut schema = super::schemars_adapter::plugin_schema_from_json(
        "memory",
        "2.0.0",
        "Private principal-and-session memory stored durably in Cozo",
        &root,
    );

    let methods = [
        (
            "create_namespace",
            method_decl_from_schemars_with_output::<CreateNamespaceInput, CreateNamespaceOutput>(
                "create_namespace",
                SideEffect::Mutation,
                true,
                "memory.namespace.create",
                "mut.data.memory.create-namespace@v1",
            ),
        ),
        (
            "delete_namespace",
            method_decl_from_schemars_with_output::<DeleteNamespaceInput, DeleteNamespaceOutput>(
                "delete_namespace",
                SideEffect::Mutation,
                true,
                "memory.namespace.delete",
                "mut.data.memory.delete-namespace@v1",
            ),
        ),
        (
            "query_namespace",
            method_decl_from_schemars_with_output::<QueryNamespaceInput, QueryNamespaceOutput>(
                "query_namespace",
                SideEffect::Read,
                true,
                "memory.namespace.read",
                "obs.data.memory.query-namespace@v1",
            ),
        ),
        (
            "insert_entry",
            method_decl_from_schemars_with_output::<InsertEntryInput, InsertEntryOutput>(
                "insert_entry",
                SideEffect::Mutation,
                false,
                "memory.entry.create",
                "mut.data.memory.insert-entry@v1",
            ),
        ),
        (
            "update_entry",
            method_decl_from_schemars_with_output::<UpdateEntryInput, UpdateEntryOutput>(
                "update_entry",
                SideEffect::Mutation,
                false,
                "memory.entry.write",
                "mut.data.memory.update-entry@v1",
            ),
        ),
        (
            "get_entry",
            method_decl_from_schemars_with_output::<GetEntryInput, GetEntryOutput>(
                "get_entry",
                SideEffect::Read,
                true,
                "memory.entry.read",
                "obs.data.memory.get-entry@v1",
            ),
        ),
        (
            "delete_entry",
            method_decl_from_schemars_with_output::<DeleteEntryInput, DeleteEntryOutput>(
                "delete_entry",
                SideEffect::Mutation,
                true,
                "memory.entry.delete",
                "mut.data.memory.delete-entry@v1",
            ),
        ),
        (
            "clear_namespace",
            method_decl_from_schemars_with_output::<ClearNamespaceInput, ClearNamespaceOutput>(
                "clear_namespace",
                SideEffect::Mutation,
                true,
                "memory.namespace.clear",
                "mut.data.memory.clear-namespace@v1",
            ),
        ),
        (
            "get_stats",
            method_decl_from_schemars_with_output::<EmptyInput, GetStatsOutput>(
                "get_stats",
                SideEffect::Read,
                true,
                "memory.stats.read",
                "obs.data.memory.get-stats@v1",
            ),
        ),
        (
            "compact",
            method_decl_from_schemars_with_output::<EmptyInput, CompactOutput>(
                "compact",
                SideEffect::Mutation,
                true,
                "memory.memory.compact",
                "mut.data.memory.compact@v1",
            ),
        ),
    ];
    schema.methods.extend(
        methods
            .into_iter()
            .map(|(name, declaration)| (name.to_string(), declaration)),
    );

    for (id, methods) in [
        ("memory.namespace.create", "create_namespace"),
        ("memory.namespace.delete", "delete_namespace"),
        ("memory.namespace.read", "query_namespace"),
        ("memory.entry.create", "insert_entry"),
        ("memory.entry.write", "update_entry"),
        ("memory.entry.read", "get_entry"),
        ("memory.entry.delete", "delete_entry"),
        ("memory.namespace.clear", "clear_namespace"),
        ("memory.stats.read", "get_stats"),
        ("memory.memory.compact", "compact"),
    ] {
        schema.capabilities.insert(
            id.to_string(),
            CapabilityDecl {
                id: id.to_string(),
                description: format!("Grants: {methods}."),
            },
        );
    }
    schema
        .capabilities
        .get_mut("memory.memory.compact")
        .expect("compact capability inserted")
        .description = "Grants only whole-store Cozo physical maintenance via compact; it does not grant namespace or entry access."
        .to_string();

    schema
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_has_typed_name_matched_methods() {
        let schema = memory_schema();
        assert_eq!(schema.version, "2.0.0");
        assert_eq!(schema.methods.len(), 10);
        for (key, method) in &schema.methods {
            assert_eq!(key, &method.name);
            assert!(method.returns.is_some(), "{key} needs a typed output");
        }
    }
}

inventory::submit! {
    crate::default_registry::PluginReg::new("memory", |_ctx| std::sync::Arc::new(MemoryPlugin::new()))
}

// Source-owned Jev field context. Candidate classifications require review.
inventory::submit! {
    op_blob::field_context::PluginFieldContexts {
        plugin_id: "memory",
        contract_sha256: "52fdf8628ab97f3f31d4723c94580e4179dce749b683a30f988126af99e16f50",
        annotations_json: r####"{"version":2,"runs":[{"model":"jev-1.16.0","questions_sha256":"ccbfe5b0f3852cf895b03e49d8f616019e7b471535a6ecde2ba77def254c27a3","date":"2026-12-28"}],"categories":["identifiers_references","quantities","devops_cloud_sre","networking_infrastructure_systems","enumerations_sets_choice","text_markup_structured_content","temporal_date_time","geospatial_physical_measurement","security_secrets_cryptography"],"types":["name","limit","config_key","structured_doc","count","timestamp","measurement","record_ref","enum"],"restricted_reasons":[],"labels":[
{"run":0,"secret":["no",40,"contents"],"personal":["no",50,"contents"],"restricted":"no","targets":["method_input:clear_namespace#/methods/clear_namespace/args"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_input:clear_namespace#/methods/clear_namespace/args/additionalProperties"]},
{"run":0,"category":0,"type":[0,970],"secret":["no",10,"model"],"personal":["no",40,"model"],"restricted":"no","targets":["method_input:clear_namespace#/methods/clear_namespace/args/properties/name"]},
{"run":0,"secret":["no",110,"panel"],"personal":["no",140,"panel"],"restricted":"unresolved","targets":["method_input:compact#/methods/compact/args"]},
{"run":0,"secret":["unresolved",70,"contents"],"personal":["unresolved",80,"contents"],"restricted":"unresolved","targets":["method_input:create_namespace#/methods/create_namespace/args"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_input:create_namespace#/methods/create_namespace/args/additionalProperties"]},
{"run":0,"secret":["no",60,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["method_input:create_namespace#/methods/create_namespace/args/properties/config"]},
{"run":0,"category":1,"type":[1,940],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:create_namespace#/methods/create_namespace/args/properties/max_entries"]},
{"run":0,"category":0,"type":[0,990],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:create_namespace#/methods/create_namespace/args/properties/name"]},
{"run":0,"category":2,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:create_namespace#/methods/create_namespace/args/properties/read_only"]},
{"run":0,"secret":["no",100,"contents"],"personal":["no",100,"contents"],"restricted":"no","targets":["method_input:delete_entry#/methods/delete_entry/args"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",50,"schema"],"restricted":"no","targets":["method_input:delete_entry#/methods/delete_entry/args/additionalProperties"]},
{"run":0,"category":3,"secret":["no",20,"model"],"personal":["no",50,"model"],"restricted":"no","targets":["method_input:delete_entry#/methods/delete_entry/args/properties/key"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_input:delete_entry#/methods/delete_entry/args/properties/namespace"]},
{"run":0,"secret":["no",40,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_input:delete_namespace#/methods/delete_namespace/args"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_input:delete_namespace#/methods/delete_namespace/args/additionalProperties"]},
{"run":0,"category":0,"type":[0,960],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:delete_namespace#/methods/delete_namespace/args/properties/name"]},
{"run":0,"secret":["no",120,"contents"],"personal":["no",120,"contents"],"restricted":"no","targets":["method_input:get_entry#/methods/get_entry/args"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",50,"schema"],"restricted":"no","targets":["method_input:get_entry#/methods/get_entry/args/additionalProperties"]},
{"run":0,"category":3,"secret":["no",40,"model"],"personal":["no",50,"model"],"restricted":"no","targets":["method_input:get_entry#/methods/get_entry/args/properties/key"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_input:get_entry#/methods/get_entry/args/properties/namespace"]},
{"run":0,"secret":["no",40,"model"],"personal":["no",70,"model"],"restricted":"unresolved","targets":["method_input:get_stats#/methods/get_stats/args"]},
{"run":0,"secret":["unresolved",120,"contents"],"personal":["unresolved",150,"contents"],"restricted":"unresolved","targets":["method_input:insert_entry#/methods/insert_entry/args"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",80,"schema"],"restricted":"no","targets":["method_input:insert_entry#/methods/insert_entry/args/additionalProperties"]},
{"run":0,"category":3,"secret":["no",20,"model"],"personal":["no",110,"model"],"restricted":"no","targets":["method_input:insert_entry#/methods/insert_entry/args/properties/key"]},
{"run":0,"category":4,"secret":["no",10,"model"],"personal":["no",50,"model"],"restricted":"no","targets":["method_input:insert_entry#/methods/insert_entry/args/properties/namespace"]},
{"run":0,"secret":["no",200,"panel"],"personal":["no",200,"panel"],"restricted":"unresolved","targets":["method_input:insert_entry#/methods/insert_entry/args/properties/value"]},
{"run":0,"secret":["no",50,"contents"],"personal":["no",70,"contents"],"restricted":"no","targets":["method_input:query_namespace#/methods/query_namespace/args"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_input:query_namespace#/methods/query_namespace/args/additionalProperties"]},
{"run":0,"category":0,"type":[0,960],"secret":["no",10,"model"],"personal":["no",80,"model"],"restricted":"no","targets":["method_input:query_namespace#/methods/query_namespace/args/properties/name"]},
{"run":0,"secret":["unresolved",100,"contents"],"personal":["unresolved",160,"contents"],"restricted":"unresolved","targets":["method_input:update_entry#/methods/update_entry/args"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",60,"schema"],"restricted":"no","targets":["method_input:update_entry#/methods/update_entry/args/additionalProperties"]},
{"run":0,"category":3,"type":[2,760],"secret":["no",30,"model"],"personal":["no",70,"model"],"restricted":"no","targets":["method_input:update_entry#/methods/update_entry/args/properties/key"]},
{"run":0,"category":4,"secret":["no",10,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_input:update_entry#/methods/update_entry/args/properties/namespace"]},
{"run":0,"category":5,"type":[3,760],"secret":["no",290,"panel"],"personal":["no",180,"panel"],"restricted":"unresolved","targets":["method_input:update_entry#/methods/update_entry/args/properties/value"]},
{"run":0,"secret":["no",70,"contents"],"personal":["no",50,"contents"],"restricted":"no","targets":["method_result:clear_namespace#/methods/clear_namespace/returns"]},
{"run":0,"category":1,"type":[4,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:clear_namespace#/methods/clear_namespace/returns/properties/deleted_entries"]},
{"run":0,"secret":["no",110,"contents"],"personal":["no",120,"contents"],"restricted":"no","targets":["method_result:compact#/methods/compact/returns"]},
{"run":0,"category":6,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:compact#/methods/compact/returns/properties/compacted_at"]},
{"run":0,"category":7,"type":[6,810],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:compact#/methods/compact/returns/properties/reclaimed_bytes"]},
{"run":0,"category":8,"secret":["no",10,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_result:compact#/methods/compact/returns/properties/scope"]},
{"run":0,"secret":["unresolved",80,"contents"],"personal":["unresolved",30,"contents"],"restricted":"unresolved","targets":["method_result:create_namespace#/methods/create_namespace/returns"]},
{"run":0,"secret":["unresolved",40,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:create_namespace#/methods/create_namespace/returns/$defs/NamespaceInfo","method_result:query_namespace#/methods/query_namespace/returns/$defs/NamespaceInfo"]},
{"run":0,"secret":["no",120,"panel"],"personal":["no",40,"panel"],"restricted":"unresolved","targets":["method_result:create_namespace#/methods/create_namespace/returns/$defs/NamespaceInfo/properties/config","method_result:query_namespace#/methods/query_namespace/returns/$defs/NamespaceInfo/properties/config"]},
{"run":0,"category":6,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:create_namespace#/methods/create_namespace/returns/$defs/NamespaceInfo/properties/created_at","method_result:query_namespace#/methods/query_namespace/returns/$defs/NamespaceInfo/properties/created_at"]},
{"run":0,"category":1,"type":[4,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:create_namespace#/methods/create_namespace/returns/$defs/NamespaceInfo/properties/entry_count","method_result:query_namespace#/methods/query_namespace/returns/$defs/NamespaceInfo/properties/entry_count"]},
{"run":0,"category":0,"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:create_namespace#/methods/create_namespace/returns/$defs/NamespaceInfo/properties/id","method_result:query_namespace#/methods/query_namespace/returns/$defs/NamespaceInfo/properties/id"]},
{"run":0,"category":1,"type":[1,960],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:create_namespace#/methods/create_namespace/returns/$defs/NamespaceInfo/properties/max_entries","method_result:query_namespace#/methods/query_namespace/returns/$defs/NamespaceInfo/properties/max_entries"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:create_namespace#/methods/create_namespace/returns/$defs/NamespaceInfo/properties/name","method_result:query_namespace#/methods/query_namespace/returns/$defs/NamespaceInfo/properties/name"]},
{"run":0,"category":2,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:create_namespace#/methods/create_namespace/returns/$defs/NamespaceInfo/properties/read_only","method_result:query_namespace#/methods/query_namespace/returns/$defs/NamespaceInfo/properties/read_only"]},
{"run":0,"category":6,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:create_namespace#/methods/create_namespace/returns/$defs/NamespaceInfo/properties/updated_at","method_result:query_namespace#/methods/query_namespace/returns/$defs/NamespaceInfo/properties/updated_at"]},
{"run":0,"category":4,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:create_namespace#/methods/create_namespace/returns/properties/created"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",20,"contents"],"restricted":"unresolved","targets":["method_result:create_namespace#/methods/create_namespace/returns/properties/namespace"]},
{"run":0,"secret":["no",70,"contents"],"personal":["no",100,"contents"],"restricted":"no","targets":["method_result:delete_entry#/methods/delete_entry/returns"]},
{"run":0,"category":0,"type":[7,840],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:delete_entry#/methods/delete_entry/returns/properties/deleted_entry_id"]},
{"run":0,"secret":["no",60,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_result:delete_namespace#/methods/delete_namespace/returns"]},
{"run":0,"category":4,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:delete_namespace#/methods/delete_namespace/returns/properties/deleted"]},
{"run":0,"category":1,"type":[4,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:delete_namespace#/methods/delete_namespace/returns/properties/deleted_entries"]},
{"run":0,"secret":["unresolved",200,"contents"],"personal":["unresolved",200,"contents"],"restricted":"unresolved","targets":["method_result:get_entry#/methods/get_entry/returns"]},
{"run":0,"secret":["unresolved",50,"contents"],"personal":["unresolved",80,"contents"],"restricted":"unresolved","targets":["method_result:get_entry#/methods/get_entry/returns/$defs/EntryInfo","method_result:insert_entry#/methods/insert_entry/returns/$defs/EntryInfo","method_result:update_entry#/methods/update_entry/returns/$defs/EntryInfo"]},
{"run":0,"category":6,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_entry#/methods/get_entry/returns/$defs/EntryInfo/properties/created_at","method_result:insert_entry#/methods/insert_entry/returns/$defs/EntryInfo/properties/created_at","method_result:update_entry#/methods/update_entry/returns/$defs/EntryInfo/properties/created_at"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:get_entry#/methods/get_entry/returns/$defs/EntryInfo/properties/id","method_result:insert_entry#/methods/insert_entry/returns/$defs/EntryInfo/properties/id","method_result:update_entry#/methods/update_entry/returns/$defs/EntryInfo/properties/id"]},
{"run":0,"category":3,"type":[2,740],"secret":["no",20,"model"],"personal":["no",60,"model"],"restricted":"no","targets":["method_result:get_entry#/methods/get_entry/returns/$defs/EntryInfo/properties/key","method_result:insert_entry#/methods/insert_entry/returns/$defs/EntryInfo/properties/key","method_result:update_entry#/methods/update_entry/returns/$defs/EntryInfo/properties/key"]},
{"run":0,"category":4,"secret":["no",10,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_result:get_entry#/methods/get_entry/returns/$defs/EntryInfo/properties/namespace","method_result:insert_entry#/methods/insert_entry/returns/$defs/EntryInfo/properties/namespace","method_result:update_entry#/methods/update_entry/returns/$defs/EntryInfo/properties/namespace"]},
{"run":0,"category":6,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_entry#/methods/get_entry/returns/$defs/EntryInfo/properties/updated_at","method_result:insert_entry#/methods/insert_entry/returns/$defs/EntryInfo/properties/updated_at","method_result:update_entry#/methods/update_entry/returns/$defs/EntryInfo/properties/updated_at"]},
{"run":0,"category":5,"secret":["no",470,"panel"],"personal":["no",140,"panel"],"restricted":"unresolved","targets":["method_result:get_entry#/methods/get_entry/returns/$defs/EntryInfo/properties/value","method_result:insert_entry#/methods/insert_entry/returns/$defs/EntryInfo/properties/value","method_result:update_entry#/methods/update_entry/returns/$defs/EntryInfo/properties/value"]},
{"run":0,"secret":["unresolved",270,"contents"],"personal":["unresolved",190,"contents"],"restricted":"unresolved","targets":["method_result:get_entry#/methods/get_entry/returns/properties/entry"]},
{"run":0,"secret":["unresolved",90,"contents"],"personal":["unresolved",90,"contents"],"restricted":"unresolved","targets":["method_result:get_entry#/methods/get_entry/returns/properties/entry/anyOf/0"]},
{"run":0,"category":0,"secret":["no",10,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_result:get_entry#/methods/get_entry/returns/properties/entry/anyOf/1"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",60,"contents"],"restricted":"no","targets":["method_result:get_stats#/methods/get_stats/returns"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:get_stats#/methods/get_stats/returns/$defs/NamespaceStats"]},
{"run":0,"category":1,"type":[4,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_stats#/methods/get_stats/returns/$defs/NamespaceStats/properties/entries"]},
{"run":0,"category":1,"type":[1,920],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_stats#/methods/get_stats/returns/$defs/NamespaceStats/properties/max_entries"]},
{"run":0,"category":0,"type":[0,960],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_stats#/methods/get_stats/returns/$defs/NamespaceStats/properties/name"]},
{"run":0,"category":2,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:get_stats#/methods/get_stats/returns/$defs/NamespaceStats/properties/read_only"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:get_stats#/methods/get_stats/returns/properties/namespaces"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:get_stats#/methods/get_stats/returns/properties/namespaces/items"]},
{"run":0,"category":1,"type":[4,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_stats#/methods/get_stats/returns/properties/total_entries"]},
{"run":0,"category":1,"type":[4,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:get_stats#/methods/get_stats/returns/properties/total_namespaces"]},
{"run":0,"secret":["unresolved",100,"contents"],"personal":["unresolved",130,"contents"],"restricted":"unresolved","targets":["method_result:insert_entry#/methods/insert_entry/returns"]},
{"run":0,"secret":["unresolved",70,"contents"],"personal":["unresolved",60,"contents"],"restricted":"unresolved","targets":["method_result:insert_entry#/methods/insert_entry/returns/properties/entry"]},
{"run":0,"category":1,"type":[4,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:insert_entry#/methods/insert_entry/returns/properties/entry_count"]},
{"run":0,"secret":["unresolved",140,"contents"],"personal":["unresolved",90,"contents"],"restricted":"unresolved","targets":["method_result:query_namespace#/methods/query_namespace/returns"]},
{"run":0,"category":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",40,"contents"],"restricted":"unresolved","targets":["method_result:query_namespace#/methods/query_namespace/returns/properties/namespace"]},
{"run":0,"secret":["unresolved",40,"contents"],"personal":["unresolved",20,"contents"],"restricted":"unresolved","targets":["method_result:query_namespace#/methods/query_namespace/returns/properties/namespace/anyOf/0"]},
{"run":0,"category":0,"secret":["no",10,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:query_namespace#/methods/query_namespace/returns/properties/namespace/anyOf/1"]},
{"run":0,"secret":["unresolved",110,"contents"],"personal":["unresolved",130,"contents"],"restricted":"unresolved","targets":["method_result:update_entry#/methods/update_entry/returns"]},
{"run":0,"secret":["unresolved",130,"contents"],"personal":["unresolved",80,"contents"],"restricted":"unresolved","targets":["method_result:update_entry#/methods/update_entry/returns/properties/entry"]},
{"run":0,"category":5,"secret":["no",310,"panel"],"personal":["no",100,"panel"],"restricted":"unresolved","targets":["method_result:update_entry#/methods/update_entry/returns/properties/previous_value"]},
{"run":0,"category":0,"secret":["no",40,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["state#/fields/backend"]},
{"run":0,"category":4,"type":[8,750],"secret":["no",20,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["state#/fields/isolation"]}
]}"####,
    }
}
// End source-owned Jev field context.
