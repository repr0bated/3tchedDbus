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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"structural_metadata","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"ed0956f3470bb95a66360f6ee82cb49b9a53be071c5e361f5fc8ac57d89b07de","st":[57,750,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"application_component","ip":[30,970],"pii":[230,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"380ebeae25e36e0899d39d71fc9d95fd1bfbb29e6dc1dad324ea254abf0d93d3","st":[24,470,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a7de6576a574d808bafcb43cea7ffc3712e3a695f979e2dfb3b55262843c3147","st":[8,940,3],"unstructured":"no","semantic_type_hint":"count"} */ /// `None` means unbounded. Zero is rejected at creation.
    pub max_entries: Option<u64>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_a4bf287e6c75ef47a792e631_structured-v2_1846","chunk_sha256":"3f78cce19505bce4cd17867ab8f348b14477a6fa14d6ed0dfe5b755c52939975","source_sha256":"9324021d5d88aeb4ba8f52dd225321bbc64ccc52af0270f9c1b26f1be18ed8ea","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_a4bf287e6c75ef47a792e631"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":490,"context":"application_component"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"policy","source_fingerprint":"f5ef5e9dcb1a16ec6688869fc1040e7437d4dcb878f6e29860d227abf25153c8","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ pub read_only: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"structural_metadata","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"4992e01c4c6bd780e26ab348c79d01016f101b455333e1617216a18ac9dbc12e","st":[8,980,3],"unstructured":"no","semantic_type_hint":"count"} */ pub entry_count: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"application_component","ip":[90,910],"pii":[310,690]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"77776ba7539c82c0b598b6dfb439c7dd3f1be2ae206a6ae6efce65d7afe6f7b0","st":[70,490,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub config: JsonValue,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"structural_metadata","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"b2fb1291ea80e6da306ed893df4d3fc709d122a84cc605582c8c8c2e4c383434","st":[68,960,1],"unstructured":"yes","semantic_type_hint":"timestamp"} */ pub created_at: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"structural_metadata","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"fde4513477432479afe47419169efe4e12f622316ea7b377f918fee411918f7e","st":[68,960,1],"unstructured":"yes","semantic_type_hint":"timestamp"} */ pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
pub struct EntryInfo {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"structural_metadata","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"e3178fb3ce7a67d9f1678ce349ed9455633384698c67e894f62b9b381a90e151","st":[57,650,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"structural_metadata","ip":[20,980],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9ba676836175d7fb94ebe81efd47c9812fdbd8400f938b1b1fb8ff4f2f406a08","st":[57,480,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub namespace: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"structural_metadata","ip":[40,960],"pii":[270,740]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6913dcf1310186a9d7d71fe88c59986377517a4a665e222f2afe95f3fbc67c51","st":[57,530,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub key: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_177","chunk_sha256":"736cf7a3fcb55526529cc068d418893c8f867b19068543a50984c110f5eb584b","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":910,"context":"arbitrary_content"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"content","source_fingerprint":"997d012274d3bd683156bf03252568d33c0d026bc68adbf4399e673340e9250a","st":[6,990,3],"unstructured":"yes","semantic_type_hint":"content_payload"} */ pub value: JsonValue,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"structural_metadata","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"f937abc6b93dba212d277c059e9ad4e96593c8ec1b1a6a9f42c649b655611a02","st":[68,960,1],"unstructured":"yes","semantic_type_hint":"timestamp"} */ pub created_at: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"structural_metadata","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"edc4419aedf86368c1bf5c1236b2c4d803cec5803cc58feaab001b19df0c511d","st":[68,960,1],"unstructured":"yes","semantic_type_hint":"timestamp"} */ pub updated_at: String,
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":240,"context":"application_component","ip":[20,980],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"184e0f2553d5410487ee4784e1ddfb76b38dfc61c36b166d21f62b5ee944f149","st":[57,560,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":280,"context":"application_component","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"7c325299148baf6faed0bd7b8def6f20e6fc670cbe4e3c9043f25d147dd5020f","st":[8,910,3],"unstructured":"no","semantic_type_hint":"count"} */ pub entries: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"application_component","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cfd63f20c7cd041c8a3f1836ee12467b800157c5fa161ad4a470c577df6bc1a2","st":[8,900,3],"unstructured":"no","semantic_type_hint":"count"} */ pub max_entries: Option<u64>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"application_component","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b9e2ba55c424d39faf79d5034435a9d20f05b7632b5dbacc5f2541bdb16867eb","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ pub read_only: bool,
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"25cea59fa8f2c4e93f57658ebf6709f5f6ff8348e3d976c8ca57bf9de82f580d","st":[62,880,3],"unstructured":"no","semantic_type_hint":"size"} */ /// Cozo does not report a reclaimed-byte delta.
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
        annotations_json: r####"{
"group#ed0956f3470bb95a66360f6ee82cb49b9a53be071c5e361f5fc8ac57d89b07de":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"structural_metadata","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"ed0956f3470bb95a66360f6ee82cb49b9a53be071c5e361f5fc8ac57d89b07de","st":[57,750,3],"unstructured":"yes","targets":["method_result:create_namespace#/methods/create_namespace/returns/$defs/NamespaceInfo/properties/id","method_result:query_namespace#/methods/query_namespace/returns/$defs/NamespaceInfo/properties/id"]},
"group#380ebeae25e36e0899d39d71fc9d95fd1bfbb29e6dc1dad324ea254abf0d93d3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"application_component","ip":[30,970],"pii":[230,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"380ebeae25e36e0899d39d71fc9d95fd1bfbb29e6dc1dad324ea254abf0d93d3","st":[24,470,3],"unstructured":"yes","targets":["method_result:create_namespace#/methods/create_namespace/returns/$defs/NamespaceInfo/properties/name","method_result:query_namespace#/methods/query_namespace/returns/$defs/NamespaceInfo/properties/name"]},
"group#a7de6576a574d808bafcb43cea7ffc3712e3a695f979e2dfb3b55262843c3147":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a7de6576a574d808bafcb43cea7ffc3712e3a695f979e2dfb3b55262843c3147","st":[8,940,3],"unstructured":"no","targets":["method_result:create_namespace#/methods/create_namespace/returns/$defs/NamespaceInfo/properties/max_entries","method_result:query_namespace#/methods/query_namespace/returns/$defs/NamespaceInfo/properties/max_entries"]},
"group#f5ef5e9dcb1a16ec6688869fc1040e7437d4dcb878f6e29860d227abf25153c8":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_a4bf287e6c75ef47a792e631_structured-v2_1846","chunk_sha256":"3f78cce19505bce4cd17867ab8f348b14477a6fa14d6ed0dfe5b755c52939975","source_sha256":"9324021d5d88aeb4ba8f52dd225321bbc64ccc52af0270f9c1b26f1be18ed8ea","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_a4bf287e6c75ef47a792e631"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":490,"context":"application_component"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"policy","source_fingerprint":"f5ef5e9dcb1a16ec6688869fc1040e7437d4dcb878f6e29860d227abf25153c8","st":[1,1000,3],"unstructured":"no","targets":["method_result:create_namespace#/methods/create_namespace/returns/$defs/NamespaceInfo/properties/read_only","method_result:query_namespace#/methods/query_namespace/returns/$defs/NamespaceInfo/properties/read_only"]},
"group#4992e01c4c6bd780e26ab348c79d01016f101b455333e1617216a18ac9dbc12e":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"structural_metadata","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"4992e01c4c6bd780e26ab348c79d01016f101b455333e1617216a18ac9dbc12e","st":[8,980,3],"unstructured":"no","targets":["method_result:create_namespace#/methods/create_namespace/returns/$defs/NamespaceInfo/properties/entry_count","method_result:query_namespace#/methods/query_namespace/returns/$defs/NamespaceInfo/properties/entry_count"]},
"group#77776ba7539c82c0b598b6dfb439c7dd3f1be2ae206a6ae6efce65d7afe6f7b0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"application_component","ip":[90,910],"pii":[310,690]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"77776ba7539c82c0b598b6dfb439c7dd3f1be2ae206a6ae6efce65d7afe6f7b0","st":[70,490,3],"unstructured":"yes","targets":["method_result:create_namespace#/methods/create_namespace/returns/$defs/NamespaceInfo/properties/config","method_result:query_namespace#/methods/query_namespace/returns/$defs/NamespaceInfo/properties/config"]},
"group#b2fb1291ea80e6da306ed893df4d3fc709d122a84cc605582c8c8c2e4c383434":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"structural_metadata","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"b2fb1291ea80e6da306ed893df4d3fc709d122a84cc605582c8c8c2e4c383434","st":[68,960,1],"unstructured":"yes","targets":["method_result:create_namespace#/methods/create_namespace/returns/$defs/NamespaceInfo/properties/created_at","method_result:query_namespace#/methods/query_namespace/returns/$defs/NamespaceInfo/properties/created_at"]},
"group#fde4513477432479afe47419169efe4e12f622316ea7b377f918fee411918f7e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"structural_metadata","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"fde4513477432479afe47419169efe4e12f622316ea7b377f918fee411918f7e","st":[68,960,1],"unstructured":"yes","targets":["method_result:create_namespace#/methods/create_namespace/returns/$defs/NamespaceInfo/properties/updated_at","method_result:query_namespace#/methods/query_namespace/returns/$defs/NamespaceInfo/properties/updated_at"]},
"group#e3178fb3ce7a67d9f1678ce349ed9455633384698c67e894f62b9b381a90e151":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"structural_metadata","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"e3178fb3ce7a67d9f1678ce349ed9455633384698c67e894f62b9b381a90e151","st":[57,650,3],"unstructured":"yes","targets":["method_result:get_entry#/methods/get_entry/returns/$defs/EntryInfo/properties/id","method_result:insert_entry#/methods/insert_entry/returns/$defs/EntryInfo/properties/id","method_result:update_entry#/methods/update_entry/returns/$defs/EntryInfo/properties/id"]},
"group#9ba676836175d7fb94ebe81efd47c9812fdbd8400f938b1b1fb8ff4f2f406a08":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"structural_metadata","ip":[20,980],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9ba676836175d7fb94ebe81efd47c9812fdbd8400f938b1b1fb8ff4f2f406a08","st":[57,480,3],"unstructured":"yes","targets":["method_result:get_entry#/methods/get_entry/returns/$defs/EntryInfo/properties/namespace","method_result:insert_entry#/methods/insert_entry/returns/$defs/EntryInfo/properties/namespace","method_result:update_entry#/methods/update_entry/returns/$defs/EntryInfo/properties/namespace"]},
"group#6913dcf1310186a9d7d71fe88c59986377517a4a665e222f2afe95f3fbc67c51":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"structural_metadata","ip":[40,960],"pii":[270,740]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6913dcf1310186a9d7d71fe88c59986377517a4a665e222f2afe95f3fbc67c51","st":[57,530,3],"unstructured":"yes","targets":["method_result:get_entry#/methods/get_entry/returns/$defs/EntryInfo/properties/key","method_result:insert_entry#/methods/insert_entry/returns/$defs/EntryInfo/properties/key","method_result:update_entry#/methods/update_entry/returns/$defs/EntryInfo/properties/key"]},
"group#997d012274d3bd683156bf03252568d33c0d026bc68adbf4399e673340e9250a":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_177","chunk_sha256":"736cf7a3fcb55526529cc068d418893c8f867b19068543a50984c110f5eb584b","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":910,"context":"arbitrary_content"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"content","source_fingerprint":"997d012274d3bd683156bf03252568d33c0d026bc68adbf4399e673340e9250a","st":[6,990,3],"unstructured":"yes","targets":["method_result:get_entry#/methods/get_entry/returns/$defs/EntryInfo/properties/value","method_result:insert_entry#/methods/insert_entry/returns/$defs/EntryInfo/properties/value","method_result:update_entry#/methods/update_entry/returns/$defs/EntryInfo/properties/value"]},
"group#f937abc6b93dba212d277c059e9ad4e96593c8ec1b1a6a9f42c649b655611a02":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"structural_metadata","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"f937abc6b93dba212d277c059e9ad4e96593c8ec1b1a6a9f42c649b655611a02","st":[68,960,1],"unstructured":"yes","targets":["method_result:get_entry#/methods/get_entry/returns/$defs/EntryInfo/properties/created_at","method_result:insert_entry#/methods/insert_entry/returns/$defs/EntryInfo/properties/created_at","method_result:update_entry#/methods/update_entry/returns/$defs/EntryInfo/properties/created_at"]},
"group#edc4419aedf86368c1bf5c1236b2c4d803cec5803cc58feaab001b19df0c511d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"structural_metadata","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"edc4419aedf86368c1bf5c1236b2c4d803cec5803cc58feaab001b19df0c511d","st":[68,960,1],"unstructured":"yes","targets":["method_result:get_entry#/methods/get_entry/returns/$defs/EntryInfo/properties/updated_at","method_result:insert_entry#/methods/insert_entry/returns/$defs/EntryInfo/properties/updated_at","method_result:update_entry#/methods/update_entry/returns/$defs/EntryInfo/properties/updated_at"]},
"group#184e0f2553d5410487ee4784e1ddfb76b38dfc61c36b166d21f62b5ee944f149":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":240,"context":"application_component","ip":[20,980],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"184e0f2553d5410487ee4784e1ddfb76b38dfc61c36b166d21f62b5ee944f149","st":[57,560,3],"unstructured":"yes","targets":["method_result:get_stats#/methods/get_stats/returns/$defs/NamespaceStats/properties/name"]},
"group#7c325299148baf6faed0bd7b8def6f20e6fc670cbe4e3c9043f25d147dd5020f":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":280,"context":"application_component","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"7c325299148baf6faed0bd7b8def6f20e6fc670cbe4e3c9043f25d147dd5020f","st":[8,910,3],"unstructured":"no","targets":["method_result:get_stats#/methods/get_stats/returns/$defs/NamespaceStats/properties/entries"]},
"group#cfd63f20c7cd041c8a3f1836ee12467b800157c5fa161ad4a470c577df6bc1a2":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"application_component","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cfd63f20c7cd041c8a3f1836ee12467b800157c5fa161ad4a470c577df6bc1a2","st":[8,900,3],"unstructured":"no","targets":["method_result:get_stats#/methods/get_stats/returns/$defs/NamespaceStats/properties/max_entries"]},
"group#b9e2ba55c424d39faf79d5034435a9d20f05b7632b5dbacc5f2541bdb16867eb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"application_component","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b9e2ba55c424d39faf79d5034435a9d20f05b7632b5dbacc5f2541bdb16867eb","st":[1,1000,3],"unstructured":"no","targets":["method_result:get_stats#/methods/get_stats/returns/$defs/NamespaceStats/properties/read_only"]},
"group#25cea59fa8f2c4e93f57658ebf6709f5f6ff8348e3d976c8ca57bf9de82f580d":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"25cea59fa8f2c4e93f57658ebf6709f5f6ff8348e3d976c8ca57bf9de82f580d","st":[62,880,3],"unstructured":"no","targets":["method_result:compact#/methods/compact/returns/properties/reclaimed_bytes"]},
"group#d46b08d585676e2d0e7af8fc36266ac1c8db827c872a7ca78c2219b72268ce73":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"application_component","ip":[20,980],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"d46b08d585676e2d0e7af8fc36266ac1c8db827c872a7ca78c2219b72268ce73","st":[66,570,3],"unstructured":"yes","targets":["state#/fields/backend"]},
"group#49009a8170a9f352bea8e4f69e2eea4ca2221f76b565df82b55c39cd9db5175a":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"identity_access","ip":[20,980],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"49009a8170a9f352bea8e4f69e2eea4ca2221f76b565df82b55c39cd9db5175a","st":[66,630,3],"unstructured":"yes","targets":["state#/fields/isolation"]},
"group#16dcc069279ff94eb54306bd39327770ad69f01b6db0249d37af3251e6ae6919":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"code_schema","ip":[20,980],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"16dcc069279ff94eb54306bd39327770ad69f01b6db0249d37af3251e6ae6919","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:clear_namespace#/methods/clear_namespace/args"]},
"group#fd2a35c4d8a00d4f043936e65a15b8f5c58910edbe8327b4bf96864cef46a058":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"code_schema","ip":[20,980],"pii":[170,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fd2a35c4d8a00d4f043936e65a15b8f5c58910edbe8327b4bf96864cef46a058","st":[58,1000,2],"unstructured":"no","targets":["method_input:clear_namespace#/methods/clear_namespace/args/additionalProperties"]},
"group#a1b8ffc9f8213ebf820dc9f0256fa6e78fd2ad81fcb15e48727d650f1ecb2345":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":220,"context":"application_component","ip":[30,980],"pii":[270,740]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a1b8ffc9f8213ebf820dc9f0256fa6e78fd2ad81fcb15e48727d650f1ecb2345","st":[57,390,3],"unstructured":"yes","targets":["method_input:clear_namespace#/methods/clear_namespace/args/properties/name"]},
"group#20bfc237cfaeebf78cae6170008f2904c4fff1d7dfdbee024761c366f5b454de":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"code_schema","ip":[20,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"20bfc237cfaeebf78cae6170008f2904c4fff1d7dfdbee024761c366f5b454de","st":[65,1000,2],"unstructured":"yes","targets":["method_result:clear_namespace#/methods/clear_namespace/returns"]},
"group#c3eada5abbec536a053f868052a7322b4e53f54b32ba0fecc0cc2325fa35abf0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":280,"context":"workflow_operation","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c3eada5abbec536a053f868052a7322b4e53f54b32ba0fecc0cc2325fa35abf0","st":[8,980,3],"unstructured":"no","targets":["method_result:clear_namespace#/methods/clear_namespace/returns/properties/deleted_entries"]},
"group#2b7bde65a5811f798c0b4a01e18c79165b0f51cdd503026f4014d8526f13ea43":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"structural_metadata","ip":[20,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2b7bde65a5811f798c0b4a01e18c79165b0f51cdd503026f4014d8526f13ea43","st":[65,1000,2],"unstructured":"yes","targets":["method_input:compact#/methods/compact/args"]},
"group#e81b9f6ffa5c214da2f8de6a7e020db693152f83d7db7c80ce122837e0a2066c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"structural_metadata","ip":[20,980],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e81b9f6ffa5c214da2f8de6a7e020db693152f83d7db7c80ce122837e0a2066c","st":[65,1000,2],"unstructured":"yes","targets":["method_result:compact#/methods/compact/returns"]},
"group#0747c8b706be65eba553771496d88d033c34e449c846ae65f4d61e7a996052e2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":260,"context":"infrastructure","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"0747c8b706be65eba553771496d88d033c34e449c846ae65f4d61e7a996052e2","st":[68,930,3],"unstructured":"yes","targets":["method_result:compact#/methods/compact/returns/properties/compacted_at"]},
"group#6269696a261d268d0ece92e285d5c4fe1a7a2f4bf4c9711feeabc35dc9e6afdd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":210,"context":"infrastructure","ip":[20,980],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6269696a261d268d0ece92e285d5c4fe1a7a2f4bf4c9711feeabc35dc9e6afdd","st":[66,500,3],"unstructured":"yes","targets":["method_result:compact#/methods/compact/returns/properties/scope"]},
"group#0cae163b9f4d6a1fb226fee7f50f32ef4a571546b43ea039c58fa17bcbf0bb2d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":220,"context":"code_schema","ip":[70,930],"pii":[260,740]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0cae163b9f4d6a1fb226fee7f50f32ef4a571546b43ea039c58fa17bcbf0bb2d","st":[65,1000,2],"unstructured":"yes","targets":["method_input:create_namespace#/methods/create_namespace/args"]},
"group#87951d11f7d983d21c21958ab6d323a05578dd55f4f749244f981693bc955c14":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"code_schema","ip":[30,980],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"87951d11f7d983d21c21958ab6d323a05578dd55f4f749244f981693bc955c14","st":[58,1000,2],"unstructured":"no","targets":["method_input:create_namespace#/methods/create_namespace/args/additionalProperties"]},
"group#c7d9d45ebdbe8d79492e2da434c1cc69da58f396ea111ed448bff2fd9781126c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"application_component","ip":[70,930],"pii":[190,810]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"c7d9d45ebdbe8d79492e2da434c1cc69da58f396ea111ed448bff2fd9781126c","st":[70,770,3],"unstructured":"yes","targets":["method_input:create_namespace#/methods/create_namespace/args/properties/config"]},
"group#1c81fa7fb17581dd7bbf4e6b4d0c7485c0be1512be9912bb91013a51bafebc33":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"1c81fa7fb17581dd7bbf4e6b4d0c7485c0be1512be9912bb91013a51bafebc33","st":[8,940,3],"unstructured":"no","targets":["method_input:create_namespace#/methods/create_namespace/args/properties/max_entries"]},
"group#8770cbde4150e087c3d541b0add53a080a7ec6a0cb9a15c5219e3787de6ac231":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"application_component","ip":[60,950],"pii":[250,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8770cbde4150e087c3d541b0add53a080a7ec6a0cb9a15c5219e3787de6ac231","st":[57,390,3],"unstructured":"yes","targets":["method_input:create_namespace#/methods/create_namespace/args/properties/name"]},
"group#983192ba4495b71362fe643f119e75a337592827be3539b73e8a52ca003332bb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"983192ba4495b71362fe643f119e75a337592827be3539b73e8a52ca003332bb","st":[1,1000,3],"unstructured":"no","targets":["method_input:create_namespace#/methods/create_namespace/args/properties/read_only"]},
"group#b87059cb5b5be3a9889a5e4b37e25397d074ee7742881b60869efeed55599f9c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"code_schema","ip":[40,970],"pii":[230,770]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b87059cb5b5be3a9889a5e4b37e25397d074ee7742881b60869efeed55599f9c","st":[65,1000,2],"unstructured":"yes","targets":["method_result:create_namespace#/methods/create_namespace/returns"]},
"group#0318661753d9f6373521f74ca8785436acce624e1c237538d6a40910255974a9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"code_schema","ip":[30,980],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0318661753d9f6373521f74ca8785436acce624e1c237538d6a40910255974a9","st":[65,940,3],"unstructured":"yes","targets":["method_result:create_namespace#/methods/create_namespace/returns/$defs/NamespaceInfo","method_result:query_namespace#/methods/query_namespace/returns/$defs/NamespaceInfo"]},
"group#ff7c80929591f440e42e7a65cb4151df179bd6947955985bad01ebf469f6b79b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":280,"context":"workflow_operation","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"ff7c80929591f440e42e7a65cb4151df179bd6947955985bad01ebf469f6b79b","st":[1,1000,3],"unstructured":"no","targets":["method_result:create_namespace#/methods/create_namespace/returns/properties/created"]},
"group#ce0081b0fd651c9e14c766d5217a1644769acabbee19f837fe058937d5fb1cab":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"application_component","ip":[50,960],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ce0081b0fd651c9e14c766d5217a1644769acabbee19f837fe058937d5fb1cab","st":[65,760,3],"unstructured":"unresolved","targets":["method_result:create_namespace#/methods/create_namespace/returns/properties/namespace"]},
"group#694c3228c98dce3497590b98e22382f657ba2b13d54dda8b22f6cd7902999de5":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"code_schema","ip":[40,960],"pii":[360,630]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"694c3228c98dce3497590b98e22382f657ba2b13d54dda8b22f6cd7902999de5","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:delete_entry#/methods/delete_entry/args"]},
"group#9d077f766fad32e7fe88ef767919b42201b7fa226fd0807ff3a767a49fbae3f5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"code_schema","ip":[10,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9d077f766fad32e7fe88ef767919b42201b7fa226fd0807ff3a767a49fbae3f5","st":[58,1000,2],"unstructured":"no","targets":["method_input:delete_entry#/methods/delete_entry/args/additionalProperties"]},
"group#e9177aa75cabcdf2991044cec469fa5902f5653619e3a64c28185f93e6dd6d10":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"structural_metadata","ip":[40,970],"pii":[280,730]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e9177aa75cabcdf2991044cec469fa5902f5653619e3a64c28185f93e6dd6d10","st":[57,540,3],"unstructured":"yes","targets":["method_input:delete_entry#/methods/delete_entry/args/properties/key"]},
"group#f6815a0d5be28dba06104d84887fc7c2f63843cdb9e3b269bbfb3cbed84c715c":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"structural_metadata","ip":[30,980],"pii":[170,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f6815a0d5be28dba06104d84887fc7c2f63843cdb9e3b269bbfb3cbed84c715c","st":[57,430,3],"unstructured":"yes","targets":["method_input:delete_entry#/methods/delete_entry/args/properties/namespace"]},
"group#298f1766bc18c10ebf4c6df771f381f4edada0bce6f7e2071af68afc03aeb78b":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"structural_metadata","ip":[40,970],"pii":[240,770]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"298f1766bc18c10ebf4c6df771f381f4edada0bce6f7e2071af68afc03aeb78b","st":[65,1000,2],"unstructured":"yes","targets":["method_result:delete_entry#/methods/delete_entry/returns"]},
"group#87de12f086a6725ec2439da4df30df186ab23270ac72e426f043b4df3883364a":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"structural_metadata","ip":[10,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"87de12f086a6725ec2439da4df30df186ab23270ac72e426f043b4df3883364a","st":[57,750,3],"unstructured":"yes","targets":["method_result:delete_entry#/methods/delete_entry/returns/properties/deleted_entry_id"]},
"group#a75fbb469fa5a6e4df68d074209cf89b54c97f0e32d262a42f0a88bb8c4d94b2":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"code_schema","ip":[20,980],"pii":[240,770]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a75fbb469fa5a6e4df68d074209cf89b54c97f0e32d262a42f0a88bb8c4d94b2","st":[65,1000,2],"unstructured":"yes","targets":["method_input:delete_namespace#/methods/delete_namespace/args"]},
"group#1fdee905a79dcf05faafb438ab3b75b40e0ac00d4c4d472636ac3f5a95b8e793":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"code_schema","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1fdee905a79dcf05faafb438ab3b75b40e0ac00d4c4d472636ac3f5a95b8e793","st":[58,1000,2],"unstructured":"no","targets":["method_input:delete_namespace#/methods/delete_namespace/args/additionalProperties"]},
"group#583c25aa64f6341e4cc6cbaacf019da8ec2a065e93582f4f0c3e0e24d4ff99af":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"code_schema","ip":[30,970],"pii":[250,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"583c25aa64f6341e4cc6cbaacf019da8ec2a065e93582f4f0c3e0e24d4ff99af","st":[24,560,3],"unstructured":"yes","targets":["method_input:delete_namespace#/methods/delete_namespace/args/properties/name"]},
"group#0b1e79d6aec3ba75e4761790ee90b41dc744339ae889b802e844e453dd896498":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"code_schema","ip":[30,970],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0b1e79d6aec3ba75e4761790ee90b41dc744339ae889b802e844e453dd896498","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:delete_namespace#/methods/delete_namespace/returns"]},
"group#e312ca34e32f42909e91c22502517f6938d8f2ab52be252ae99519338cb1d4a4":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"workflow_operation","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"e312ca34e32f42909e91c22502517f6938d8f2ab52be252ae99519338cb1d4a4","st":[1,1000,3],"unstructured":"no","targets":["method_result:delete_namespace#/methods/delete_namespace/returns/properties/deleted"]},
"group#2cd07a33d3041f2768ec6bbe15c4f85a8150d5235e4c5d1c3592c2c855b45f18":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"structural_metadata","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2cd07a33d3041f2768ec6bbe15c4f85a8150d5235e4c5d1c3592c2c855b45f18","st":[8,990,3],"unstructured":"no","targets":["method_result:delete_namespace#/methods/delete_namespace/returns/properties/deleted_entries"]},
"group#b9ed8a896c745ca4a0d7c8bc061d65b084d4595bcec6d85e03a3a48027405cca":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"code_schema","ip":[30,980],"pii":[220,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b9ed8a896c745ca4a0d7c8bc061d65b084d4595bcec6d85e03a3a48027405cca","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:get_entry#/methods/get_entry/args"]},
"group#3a924364529e7172d9a3cbf0fcdee75baebff5740fe2e22ffebdccb5c909350b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"code_schema","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3a924364529e7172d9a3cbf0fcdee75baebff5740fe2e22ffebdccb5c909350b","st":[58,1000,2],"unstructured":"no","targets":["method_input:get_entry#/methods/get_entry/args/additionalProperties"]},
"group#35661b201024c036bb0834f9ce293fecb2a56bc790a0fbb06a9f01fc0fcd8080":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[40,960],"pii":[320,690]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"35661b201024c036bb0834f9ce293fecb2a56bc790a0fbb06a9f01fc0fcd8080","st":[24,520,3],"unstructured":"yes","targets":["method_input:get_entry#/methods/get_entry/args/properties/key"]},
"group#ce03c5fed3c522f3d58517cc0d9b9877115c3bc62152ff7d03e0d059a2a546a0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"structural_metadata","ip":[30,970],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ce03c5fed3c522f3d58517cc0d9b9877115c3bc62152ff7d03e0d059a2a546a0","st":[24,520,3],"unstructured":"yes","targets":["method_input:get_entry#/methods/get_entry/args/properties/namespace"]},
"group#74556d6821bda19e0829550304947c7f792fe3025643863543d90212ea797c66":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"code_schema","ip":[50,950],"pii":[530,460]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"74556d6821bda19e0829550304947c7f792fe3025643863543d90212ea797c66","st":[65,1000,2],"unstructured":"yes","targets":["method_result:get_entry#/methods/get_entry/returns"]},
"group#5ad40a36f46828655fedc6722fa4819913345330c12bfec9a99e9afbbaac0dc8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"code_schema","ip":[40,960],"pii":[360,660]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5ad40a36f46828655fedc6722fa4819913345330c12bfec9a99e9afbbaac0dc8","st":[65,920,3],"unstructured":"yes","targets":["method_result:get_entry#/methods/get_entry/returns/$defs/EntryInfo","method_result:insert_entry#/methods/insert_entry/returns/$defs/EntryInfo","method_result:update_entry#/methods/update_entry/returns/$defs/EntryInfo"]},
"group#daa6aa65694b7fb40ab02182d3757d93ca6cf85716799b22375a9ade492b7c9d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"code_schema","ip":[70,930],"pii":[490,520]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"daa6aa65694b7fb40ab02182d3757d93ca6cf85716799b22375a9ade492b7c9d","st":[65,770,3],"unstructured":"yes","targets":["method_result:get_entry#/methods/get_entry/returns/properties/entry"]},
"group#88d3c9c6251470ab0136d483f5bb074b6b94b14d45b840f44d4738ca9212cd9f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"code_schema","ip":[40,960],"pii":[360,650]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"88d3c9c6251470ab0136d483f5bb074b6b94b14d45b840f44d4738ca9212cd9f","st":[59,1000,2],"unstructured":"yes","targets":["method_result:get_entry#/methods/get_entry/returns/properties/entry/anyOf/0"]},
"group#678e9effb434de4f0ac2dc9f92d486526d0eb0100bb9e02572f4116453f0315d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"code_schema","ip":[20,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"678e9effb434de4f0ac2dc9f92d486526d0eb0100bb9e02572f4116453f0315d","st":[40,1000,2],"unstructured":"no","targets":["method_result:get_entry#/methods/get_entry/returns/properties/entry/anyOf/1"]},
"group#61f62ae7457b996dcab8f56c972a281ca22aff54885380da84216318c0620340":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"code_schema","ip":[10,990],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"61f62ae7457b996dcab8f56c972a281ca22aff54885380da84216318c0620340","st":[65,1000,2],"unstructured":"yes","targets":["method_input:get_stats#/methods/get_stats/args"]},
"group#dd230c61490297ec2af2595f5069fa1fe85dc457a82a1b22c01c9fd9a504254d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"code_schema","ip":[40,970],"pii":[290,710]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"dd230c61490297ec2af2595f5069fa1fe85dc457a82a1b22c01c9fd9a504254d","st":[65,1000,2],"unstructured":"yes","targets":["method_result:get_stats#/methods/get_stats/returns"]},
"group#05494333bac13b4f74d10a18a185bcaf8581d70825fbe0d01ebbee9d4006fad4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"code_schema","ip":[20,980],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"05494333bac13b4f74d10a18a185bcaf8581d70825fbe0d01ebbee9d4006fad4","st":[65,940,3],"unstructured":"unresolved","targets":["method_result:get_stats#/methods/get_stats/returns/$defs/NamespaceStats"]},
"group#e012c3a65013b3dfc744e377793ad2660e4d6eb8cd335bfcc0b0cc6ab3a6b29e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"structural_metadata","ip":[20,980],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e012c3a65013b3dfc744e377793ad2660e4d6eb8cd335bfcc0b0cc6ab3a6b29e","st":[3,990,3],"unstructured":"yes","targets":["method_result:get_stats#/methods/get_stats/returns/properties/namespaces"]},
"group#21670378c23298d77218159ca85310bbdc1279b289bdbed384140a271964fc8d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"structural_metadata","ip":[30,980],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"21670378c23298d77218159ca85310bbdc1279b289bdbed384140a271964fc8d","st":[59,1000,2],"unstructured":"unresolved","targets":["method_result:get_stats#/methods/get_stats/returns/properties/namespaces/items"]},
"group#4be7e8268947489562a4951ffc23c40ee3282f6f7103ffb63e0869192fe014d3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"structural_metadata","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"4be7e8268947489562a4951ffc23c40ee3282f6f7103ffb63e0869192fe014d3","st":[8,940,3],"unstructured":"no","targets":["method_result:get_stats#/methods/get_stats/returns/properties/total_entries"]},
"group#8504455791902e98361dba7c5891c7247da3ed74ef9a3bddecf959c59e613ef2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"structural_metadata","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"8504455791902e98361dba7c5891c7247da3ed74ef9a3bddecf959c59e613ef2","st":[8,920,3],"unstructured":"no","targets":["method_result:get_stats#/methods/get_stats/returns/properties/total_namespaces"]},
"group#0bceef0c8c281609000c435a87f7730a486beb2e696f2ed986f2ccb2662e658b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"code_schema","ip":[50,960],"pii":[490,520]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0bceef0c8c281609000c435a87f7730a486beb2e696f2ed986f2ccb2662e658b","st":[65,1000,2],"unstructured":"yes","targets":["method_input:insert_entry#/methods/insert_entry/args"]},
"group#f04d38044e235f42939af6f2a03d1ee276800a956ba1ae43b987147dc265cdff":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"code_schema","ip":[50,950],"pii":[210,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f04d38044e235f42939af6f2a03d1ee276800a956ba1ae43b987147dc265cdff","st":[58,1000,2],"unstructured":"no","targets":["method_input:insert_entry#/methods/insert_entry/args/additionalProperties"]},
"group#1288c386918ed1c3c9a05f1faedc481fdc7760363ecc9edafd6ad11a6a4023f8":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"structural_metadata","ip":[40,960],"pii":[370,640]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"1288c386918ed1c3c9a05f1faedc481fdc7760363ecc9edafd6ad11a6a4023f8","st":[24,560,3],"unstructured":"yes","targets":["method_input:insert_entry#/methods/insert_entry/args/properties/key"]},
"group#ba8ac6ee7655f6c18af6ef9df89d94e9416af42da8ec12d4e9ad7b5fc026fe48":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"structural_metadata","ip":[20,980],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ba8ac6ee7655f6c18af6ef9df89d94e9416af42da8ec12d4e9ad7b5fc026fe48","st":[24,540,3],"unstructured":"yes","targets":["method_input:insert_entry#/methods/insert_entry/args/properties/namespace"]},
"group#f20930f21aca70c974c65fd37a835268ad048f4c57f04862617562825eb19fc8":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_325","chunk_sha256":"736cf7a3fcb55526529cc068d418893c8f867b19068543a50984c110f5eb584b","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":890,"context":"arbitrary_content"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"content","source_fingerprint":"f20930f21aca70c974c65fd37a835268ad048f4c57f04862617562825eb19fc8","st":[6,980,3],"unstructured":"yes","targets":["method_input:insert_entry#/methods/insert_entry/args/properties/value"]},
"group#86309b01dc1ac1abfd6bb1c1482119282ae3216092e8574a4d6d924b5bc7defd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"code_schema","ip":[50,950],"pii":[350,670]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"86309b01dc1ac1abfd6bb1c1482119282ae3216092e8574a4d6d924b5bc7defd","st":[65,1000,2],"unstructured":"yes","targets":["method_result:insert_entry#/methods/insert_entry/returns"]},
"group#ce71c0937b35540e67357c98715306a5586cd76ad0a4e7d1fe610bb0635d690f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"code_schema","ip":[70,940],"pii":[380,620]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ce71c0937b35540e67357c98715306a5586cd76ad0a4e7d1fe610bb0635d690f","st":[65,750,3],"unstructured":"yes","targets":["method_result:insert_entry#/methods/insert_entry/returns/properties/entry"]},
"group#14f791ea9427aadf60fe21d430735c12f1b16f259c8a13afaa2b931d6564e3c0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"structural_metadata","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"14f791ea9427aadf60fe21d430735c12f1b16f259c8a13afaa2b931d6564e3c0","st":[8,960,3],"unstructured":"no","targets":["method_result:insert_entry#/methods/insert_entry/returns/properties/entry_count"]},
"group#8c8bd882dc57c6b31616032a430b3549b5685b0086330b3083d448b2bf3d7164":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"code_schema","ip":[50,950],"pii":[180,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8c8bd882dc57c6b31616032a430b3549b5685b0086330b3083d448b2bf3d7164","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:query_namespace#/methods/query_namespace/args"]},
"group#9f28c06148bda41e95e200339ad6f8804857551593dd24a27e8289fbfdd36a50":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"code_schema","ip":[30,980],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9f28c06148bda41e95e200339ad6f8804857551593dd24a27e8289fbfdd36a50","st":[58,1000,2],"unstructured":"no","targets":["method_input:query_namespace#/methods/query_namespace/args/additionalProperties"]},
"group#66e97ceef7bf1d532a9656767ed24aaaf13a2f1f4e3fdbc9558d6498da874c1b":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_174","chunk_sha256":"1299269ea94776efcdfb12941fbc444a687e582262e03760569ec1d192d19217","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"66e97ceef7bf1d532a9656767ed24aaaf13a2f1f4e3fdbc9558d6498da874c1b","st":[24,640,3],"unstructured":"yes","targets":["method_input:query_namespace#/methods/query_namespace/args/properties/name"]},
"group#07291b5019f5c8c512573d23bbb071ab0cc5c5f9a494d6714aa132e1807ae3d8":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_6378b427118371a868aa82ee_structured-v3_0","chunk_sha256":"a2846f8f3a6953482076169aa1d650a1567d03388304618144967eb923a46afd","source_sha256":"fdfbb6847f26abe30548c5fe29529444807c17c5749a231c30b3304f4ed45b01","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-to-policy/3b29242c6313395278dc521426e5ed301a3a12c8/go/docs/ocm/final-outputs/assessment-results.json","version_id":"ver_6378b427118371a868aa82ee"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"07291b5019f5c8c512573d23bbb071ab0cc5c5f9a494d6714aa132e1807ae3d8","st":[65,1000,2],"unstructured":"yes","targets":["method_result:query_namespace#/methods/query_namespace/returns"]},
"group#ae34042eb134a94f321692bb4c9b040535b5f58790689389e16c546f14ccf38d":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_240","chunk_sha256":"06e47a4e3d31b0405f7d45625bbfb15348b1c269ea9fbdb182abe12667437111","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":440,"context":"code_schema"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"ae34042eb134a94f321692bb4c9b040535b5f58790689389e16c546f14ccf38d","st":[65,370,3],"unstructured":"unresolved","targets":["method_result:query_namespace#/methods/query_namespace/returns/properties/namespace"]},
"group#42d1a4f5142a547bf494d4ea05ef6b5d018444186037e90251ed32223ac76a2b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"code_schema","ip":[30,980],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"42d1a4f5142a547bf494d4ea05ef6b5d018444186037e90251ed32223ac76a2b","st":[59,1000,2],"unstructured":"unresolved","targets":["method_result:query_namespace#/methods/query_namespace/returns/properties/namespace/anyOf/0"]},
"group#05ea2c87ac953c5deecc8970e2298c2f43a95e359cef84f36fa0d001a483fa6c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"code_schema","ip":[20,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"05ea2c87ac953c5deecc8970e2298c2f43a95e359cef84f36fa0d001a483fa6c","st":[40,1000,2],"unstructured":"no","targets":["method_result:query_namespace#/methods/query_namespace/returns/properties/namespace/anyOf/1"]},
"group#f7b84525c7db7eb36d1b319aee645d4c8e8e0091915ddf9cdffba142edb03cf2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"code_schema","ip":[100,900],"pii":[610,580]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f7b84525c7db7eb36d1b319aee645d4c8e8e0091915ddf9cdffba142edb03cf2","st":[65,1000,2],"unstructured":"yes","targets":["method_input:update_entry#/methods/update_entry/args"]},
"group#86ada2251a4743bf99ff6310e1c6f2189f3cf5b2dac66391bc16bcef2249fdc9":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"code_schema","ip":[30,970],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"86ada2251a4743bf99ff6310e1c6f2189f3cf5b2dac66391bc16bcef2249fdc9","st":[58,1000,2],"unstructured":"no","targets":["method_input:update_entry#/methods/update_entry/args/additionalProperties"]},
"group#253bff0107dfb10bf46beda18f661d35e8611bc4b19b8bc585df43716d53c765":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"structural_metadata","ip":[50,960],"pii":[320,690]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"253bff0107dfb10bf46beda18f661d35e8611bc4b19b8bc585df43716d53c765","st":[24,540,3],"unstructured":"yes","targets":["method_input:update_entry#/methods/update_entry/args/properties/key"]},
"group#8f7565b72b3c5896727c91e76dcbade75e8e5d293834e00b2d60bce69e99f38f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"structural_metadata","ip":[30,970],"pii":[170,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8f7565b72b3c5896727c91e76dcbade75e8e5d293834e00b2d60bce69e99f38f","st":[24,450,3],"unstructured":"yes","targets":["method_input:update_entry#/methods/update_entry/args/properties/namespace"]},
"group#a2965ac268a0ae167bf524c387ac8d5d6014c8fb30226da013d7c65ff2426a47":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"arbitrary_content","ip":[140,860],"pii":[720,690]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"a2965ac268a0ae167bf524c387ac8d5d6014c8fb30226da013d7c65ff2426a47","st":[6,990,3],"unstructured":"yes","targets":["method_input:update_entry#/methods/update_entry/args/properties/value"]},
"group#14be13cb1848f9868e2bd1cf97959e331d3b98bff5e823aa49d0c672066d2c26":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"structural_metadata","ip":[30,970],"pii":[570,500]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"14be13cb1848f9868e2bd1cf97959e331d3b98bff5e823aa49d0c672066d2c26","st":[65,1000,2],"unstructured":"yes","targets":["method_result:update_entry#/methods/update_entry/returns"]},
"group#0cebf6f469ca2d4ed9780a0111f59b1299d938d77c1b01c442ecd09366056639":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"structural_metadata","ip":[70,940],"pii":[500,480]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0cebf6f469ca2d4ed9780a0111f59b1299d938d77c1b01c442ecd09366056639","st":[65,770,3],"unstructured":"unresolved","targets":["method_result:update_entry#/methods/update_entry/returns/properties/entry"]},
"group#c6ce0324a5fbcd8e821dcbcd36ef12cdf04fdf0d6dc4c98fdc50f3b430b41dd1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"arbitrary_content","ip":[100,900],"pii":[680,650]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c6ce0324a5fbcd8e821dcbcd36ef12cdf04fdf0d6dc4c98fdc50f3b430b41dd1","st":[6,970,3],"unstructured":"yes","targets":["method_result:update_entry#/methods/update_entry/returns/properties/previous_value"]}
}"####,
    }
}
// End source-owned Jev field context.
