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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"e27c83e5f212738d60f504847babed52cea3005d1df6a617e9b2f389314fb69e","unstructured":"yes"} */ pub id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"6903e1ee17cfbfa3182f15b8b129bac75fa501ff7e38b1bdb5b7a969b12b8f81","unstructured":"yes"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"ddd3fe7a8af632a3c978bd8f4982467d91176790e7d4fbc0034950ec5c699792","unstructured":"no"} */ /// `None` means unbounded. Zero is rejected at creation.
    pub max_entries: Option<u64>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_a4bf287e6c75ef47a792e631_structured-v2_1846","chunk_sha256":"3f78cce19505bce4cd17867ab8f348b14477a6fa14d6ed0dfe5b755c52939975","source_sha256":"9324021d5d88aeb4ba8f52dd225321bbc64ccc52af0270f9c1b26f1be18ed8ea","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_a4bf287e6c75ef47a792e631"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"policy","source_fingerprint":"6f63386cea6d218f46ccf7c3be034cd5b398e1af38f1cb9477d47b26214dbfd4","unstructured":"no"} */ pub read_only: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"9902eef25fa689f4de8619d79b87ef7cd227adc5a5b10c3efeef3df191f7c1e6","unstructured":"no"} */ pub entry_count: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"ef8c9b4e78032da1d93c645e848fb492872fbbb2aac6d687bd19409684d0b941","unstructured":"yes"} */ pub config: JsonValue,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"b1e20f494fd5404844f8a69f1f3f962e679c4c3a1e238bc678edc241bdc9834b","unstructured":"yes"} */ pub created_at: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"6e582ed9da819dbbe3de6a8ab13091023a2f6f5ec54115ae17a7bb72b5e2febd","unstructured":"yes"} */ pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
pub struct EntryInfo {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"fc4fefc002dc646891d61b6c02927038b50f756b973dc943fa85fa9773c70a45","unstructured":"yes"} */ pub id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8f66ff58defc7771c7ed7bc86d440dd2f5f6db73df92d59535e1c5ffb8420827","unstructured":"yes"} */ pub namespace: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"db4bae9b5aec92c217b98f4ae432dcf560e48b2672ddb3acb0f241249e2c968b","unstructured":"yes"} */ pub key: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_177","chunk_sha256":"736cf7a3fcb55526529cc068d418893c8f867b19068543a50984c110f5eb584b","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"content","source_fingerprint":"c9b04a499348dc605d1021b30e80101d7c5a94e210480e6983da39f1eda8a7b6","unstructured":"yes"} */ pub value: JsonValue,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"50f07f73db51b4c1708e8c5d18186a9688bde30c3912b917e37a150450dec41e","unstructured":"yes"} */ pub created_at: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"a25e09d77a58430ebb814cc1be67b7ed8ae83df830ce06b9a559baa66cf63b6a","unstructured":"yes"} */ pub updated_at: String,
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"498a200482c2d0c45694b2d48f32646359f5a583c92db3501975efe1e441b7a0","unstructured":"yes"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"ca818163bad3b97fbce4ab2ea69af28031d2a1215fc822da0074595ea1612993","unstructured":"no"} */ pub entries: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e657b3cc9d4243d9e51a2f7e62d27507fe7144663c0351d1f5823578027b270f","unstructured":"no"} */ pub max_entries: Option<u64>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3d1c1c2c462be3553e1592fb8a5df7cc2d002ac1c9c6872faa5eb1078ad3f7a2","unstructured":"no"} */ pub read_only: bool,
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"8dcfed0b473b5b3209c2704d7a20110c0d9edf67d62fcd2458ca2a77dc54a41a","unstructured":"no"} */ /// Cozo does not report a reclaimed-byte delta.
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
"group#e27c83e5f212738d60f504847babed52cea3005d1df6a617e9b2f389314fb69e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"e27c83e5f212738d60f504847babed52cea3005d1df6a617e9b2f389314fb69e","unstructured":"yes","targets":["method_result:create_namespace#/methods/create_namespace/returns/$defs/NamespaceInfo/properties/id","method_result:query_namespace#/methods/query_namespace/returns/$defs/NamespaceInfo/properties/id"]},
"group#6903e1ee17cfbfa3182f15b8b129bac75fa501ff7e38b1bdb5b7a969b12b8f81":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"6903e1ee17cfbfa3182f15b8b129bac75fa501ff7e38b1bdb5b7a969b12b8f81","unstructured":"yes","targets":["method_result:create_namespace#/methods/create_namespace/returns/$defs/NamespaceInfo/properties/name","method_result:query_namespace#/methods/query_namespace/returns/$defs/NamespaceInfo/properties/name"]},
"group#ddd3fe7a8af632a3c978bd8f4982467d91176790e7d4fbc0034950ec5c699792":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"ddd3fe7a8af632a3c978bd8f4982467d91176790e7d4fbc0034950ec5c699792","unstructured":"no","targets":["method_result:create_namespace#/methods/create_namespace/returns/$defs/NamespaceInfo/properties/max_entries","method_result:query_namespace#/methods/query_namespace/returns/$defs/NamespaceInfo/properties/max_entries"]},
"group#6f63386cea6d218f46ccf7c3be034cd5b398e1af38f1cb9477d47b26214dbfd4":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_a4bf287e6c75ef47a792e631_structured-v2_1846","chunk_sha256":"3f78cce19505bce4cd17867ab8f348b14477a6fa14d6ed0dfe5b755c52939975","source_sha256":"9324021d5d88aeb4ba8f52dd225321bbc64ccc52af0270f9c1b26f1be18ed8ea","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_a4bf287e6c75ef47a792e631"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"policy","source_fingerprint":"6f63386cea6d218f46ccf7c3be034cd5b398e1af38f1cb9477d47b26214dbfd4","unstructured":"no","targets":["method_result:create_namespace#/methods/create_namespace/returns/$defs/NamespaceInfo/properties/read_only","method_result:query_namespace#/methods/query_namespace/returns/$defs/NamespaceInfo/properties/read_only"]},
"group#9902eef25fa689f4de8619d79b87ef7cd227adc5a5b10c3efeef3df191f7c1e6":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"9902eef25fa689f4de8619d79b87ef7cd227adc5a5b10c3efeef3df191f7c1e6","unstructured":"no","targets":["method_result:create_namespace#/methods/create_namespace/returns/$defs/NamespaceInfo/properties/entry_count","method_result:query_namespace#/methods/query_namespace/returns/$defs/NamespaceInfo/properties/entry_count"]},
"group#ef8c9b4e78032da1d93c645e848fb492872fbbb2aac6d687bd19409684d0b941":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"ef8c9b4e78032da1d93c645e848fb492872fbbb2aac6d687bd19409684d0b941","unstructured":"yes","targets":["method_result:create_namespace#/methods/create_namespace/returns/$defs/NamespaceInfo/properties/config","method_result:query_namespace#/methods/query_namespace/returns/$defs/NamespaceInfo/properties/config"]},
"group#b1e20f494fd5404844f8a69f1f3f962e679c4c3a1e238bc678edc241bdc9834b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"b1e20f494fd5404844f8a69f1f3f962e679c4c3a1e238bc678edc241bdc9834b","unstructured":"yes","targets":["method_result:create_namespace#/methods/create_namespace/returns/$defs/NamespaceInfo/properties/created_at","method_result:query_namespace#/methods/query_namespace/returns/$defs/NamespaceInfo/properties/created_at"]},
"group#6e582ed9da819dbbe3de6a8ab13091023a2f6f5ec54115ae17a7bb72b5e2febd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"6e582ed9da819dbbe3de6a8ab13091023a2f6f5ec54115ae17a7bb72b5e2febd","unstructured":"yes","targets":["method_result:create_namespace#/methods/create_namespace/returns/$defs/NamespaceInfo/properties/updated_at","method_result:query_namespace#/methods/query_namespace/returns/$defs/NamespaceInfo/properties/updated_at"]},
"group#fc4fefc002dc646891d61b6c02927038b50f756b973dc943fa85fa9773c70a45":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"fc4fefc002dc646891d61b6c02927038b50f756b973dc943fa85fa9773c70a45","unstructured":"yes","targets":["method_result:get_entry#/methods/get_entry/returns/$defs/EntryInfo/properties/id","method_result:insert_entry#/methods/insert_entry/returns/$defs/EntryInfo/properties/id","method_result:update_entry#/methods/update_entry/returns/$defs/EntryInfo/properties/id"]},
"group#8f66ff58defc7771c7ed7bc86d440dd2f5f6db73df92d59535e1c5ffb8420827":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8f66ff58defc7771c7ed7bc86d440dd2f5f6db73df92d59535e1c5ffb8420827","unstructured":"yes","targets":["method_result:get_entry#/methods/get_entry/returns/$defs/EntryInfo/properties/namespace","method_result:insert_entry#/methods/insert_entry/returns/$defs/EntryInfo/properties/namespace","method_result:update_entry#/methods/update_entry/returns/$defs/EntryInfo/properties/namespace"]},
"group#db4bae9b5aec92c217b98f4ae432dcf560e48b2672ddb3acb0f241249e2c968b":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"db4bae9b5aec92c217b98f4ae432dcf560e48b2672ddb3acb0f241249e2c968b","unstructured":"yes","targets":["method_result:get_entry#/methods/get_entry/returns/$defs/EntryInfo/properties/key","method_result:insert_entry#/methods/insert_entry/returns/$defs/EntryInfo/properties/key","method_result:update_entry#/methods/update_entry/returns/$defs/EntryInfo/properties/key"]},
"group#c9b04a499348dc605d1021b30e80101d7c5a94e210480e6983da39f1eda8a7b6":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_177","chunk_sha256":"736cf7a3fcb55526529cc068d418893c8f867b19068543a50984c110f5eb584b","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"content","source_fingerprint":"c9b04a499348dc605d1021b30e80101d7c5a94e210480e6983da39f1eda8a7b6","unstructured":"yes","targets":["method_result:get_entry#/methods/get_entry/returns/$defs/EntryInfo/properties/value","method_result:insert_entry#/methods/insert_entry/returns/$defs/EntryInfo/properties/value","method_result:update_entry#/methods/update_entry/returns/$defs/EntryInfo/properties/value"]},
"group#50f07f73db51b4c1708e8c5d18186a9688bde30c3912b917e37a150450dec41e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"50f07f73db51b4c1708e8c5d18186a9688bde30c3912b917e37a150450dec41e","unstructured":"yes","targets":["method_result:get_entry#/methods/get_entry/returns/$defs/EntryInfo/properties/created_at","method_result:insert_entry#/methods/insert_entry/returns/$defs/EntryInfo/properties/created_at","method_result:update_entry#/methods/update_entry/returns/$defs/EntryInfo/properties/created_at"]},
"group#a25e09d77a58430ebb814cc1be67b7ed8ae83df830ce06b9a559baa66cf63b6a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"a25e09d77a58430ebb814cc1be67b7ed8ae83df830ce06b9a559baa66cf63b6a","unstructured":"yes","targets":["method_result:get_entry#/methods/get_entry/returns/$defs/EntryInfo/properties/updated_at","method_result:insert_entry#/methods/insert_entry/returns/$defs/EntryInfo/properties/updated_at","method_result:update_entry#/methods/update_entry/returns/$defs/EntryInfo/properties/updated_at"]},
"group#498a200482c2d0c45694b2d48f32646359f5a583c92db3501975efe1e441b7a0":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"498a200482c2d0c45694b2d48f32646359f5a583c92db3501975efe1e441b7a0","unstructured":"yes","targets":["method_result:get_stats#/methods/get_stats/returns/$defs/NamespaceStats/properties/name"]},
"group#ca818163bad3b97fbce4ab2ea69af28031d2a1215fc822da0074595ea1612993":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"ca818163bad3b97fbce4ab2ea69af28031d2a1215fc822da0074595ea1612993","unstructured":"no","targets":["method_result:get_stats#/methods/get_stats/returns/$defs/NamespaceStats/properties/entries"]},
"group#e657b3cc9d4243d9e51a2f7e62d27507fe7144663c0351d1f5823578027b270f":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e657b3cc9d4243d9e51a2f7e62d27507fe7144663c0351d1f5823578027b270f","unstructured":"no","targets":["method_result:get_stats#/methods/get_stats/returns/$defs/NamespaceStats/properties/max_entries"]},
"group#3d1c1c2c462be3553e1592fb8a5df7cc2d002ac1c9c6872faa5eb1078ad3f7a2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3d1c1c2c462be3553e1592fb8a5df7cc2d002ac1c9c6872faa5eb1078ad3f7a2","unstructured":"no","targets":["method_result:get_stats#/methods/get_stats/returns/$defs/NamespaceStats/properties/read_only"]},
"group#8dcfed0b473b5b3209c2704d7a20110c0d9edf67d62fcd2458ca2a77dc54a41a":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"8dcfed0b473b5b3209c2704d7a20110c0d9edf67d62fcd2458ca2a77dc54a41a","unstructured":"no","targets":["method_result:compact#/methods/compact/returns/properties/reclaimed_bytes"]},
"group#e5f18ee9ecde75a2178e22161ed014c8c85dbba3a3fd5f236ad17ce0f13f64a2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"e5f18ee9ecde75a2178e22161ed014c8c85dbba3a3fd5f236ad17ce0f13f64a2","unstructured":"yes","targets":["state#/fields/backend"]},
"group#d0e3228591a8a42aadd835d0a6bbc02cb0f824902fdb9144dc72d78cc646bff5":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"d0e3228591a8a42aadd835d0a6bbc02cb0f824902fdb9144dc72d78cc646bff5","unstructured":"yes","targets":["state#/fields/isolation"]},
"group#853b08bba5de06d31dc0572fa5a7177346663028521f922023d1c55852a964c3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"853b08bba5de06d31dc0572fa5a7177346663028521f922023d1c55852a964c3","unstructured":"unresolved","targets":["method_input:clear_namespace#/methods/clear_namespace/args"]},
"group#a031477dee1030999af78d569968dfda51ada38a19e78b78cb45386254d81094":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a031477dee1030999af78d569968dfda51ada38a19e78b78cb45386254d81094","unstructured":"no","targets":["method_input:clear_namespace#/methods/clear_namespace/args/additionalProperties"]},
"group#4d966ae5f3cab633d4dac7a06eee71068533cee4547d91f50e778e7355ab01c6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4d966ae5f3cab633d4dac7a06eee71068533cee4547d91f50e778e7355ab01c6","unstructured":"yes","targets":["method_input:clear_namespace#/methods/clear_namespace/args/properties/name"]},
"group#b268ed545ec4b344c50e445ddb26f930b668baf7b7c85eec537f8cb14c8a8768":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b268ed545ec4b344c50e445ddb26f930b668baf7b7c85eec537f8cb14c8a8768","unstructured":"yes","targets":["method_result:clear_namespace#/methods/clear_namespace/returns"]},
"group#3e4cdba449294832926b96da37ace3bf576e56e334d4a3b070173f74127f0552":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3e4cdba449294832926b96da37ace3bf576e56e334d4a3b070173f74127f0552","unstructured":"no","targets":["method_result:clear_namespace#/methods/clear_namespace/returns/properties/deleted_entries"]},
"group#ed9cb336a038fe47d252ec37784bb835684850d3d47b161e8a7a1fd138c283fe":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ed9cb336a038fe47d252ec37784bb835684850d3d47b161e8a7a1fd138c283fe","unstructured":"yes","targets":["method_input:compact#/methods/compact/args"]},
"group#70ede002b4536ac312db4510efac99eac89e5ad2da112bdfcef3b547910be13b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"70ede002b4536ac312db4510efac99eac89e5ad2da112bdfcef3b547910be13b","unstructured":"yes","targets":["method_result:compact#/methods/compact/returns"]},
"group#c48692e0945c3a5d0c64b75efc2b7ed5d70f3dcc97e21f0864bb8cd1258545e6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"c48692e0945c3a5d0c64b75efc2b7ed5d70f3dcc97e21f0864bb8cd1258545e6","unstructured":"yes","targets":["method_result:compact#/methods/compact/returns/properties/compacted_at"]},
"group#e8e8521ef142a95ae1cb20ae8f0bde81bfa6071a30c0cfe4421643c1cf9bfdef":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e8e8521ef142a95ae1cb20ae8f0bde81bfa6071a30c0cfe4421643c1cf9bfdef","unstructured":"yes","targets":["method_result:compact#/methods/compact/returns/properties/scope"]},
"group#79029f8eeb899c166d08010e994e9fafd543e1b9e97dff874e43c1d9dcabd59d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"79029f8eeb899c166d08010e994e9fafd543e1b9e97dff874e43c1d9dcabd59d","unstructured":"yes","targets":["method_input:create_namespace#/methods/create_namespace/args"]},
"group#89ef180cadb1086bb3e781f5a3bb7ba64b3aeea2e69a0b5d20e25bd15612321d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"89ef180cadb1086bb3e781f5a3bb7ba64b3aeea2e69a0b5d20e25bd15612321d","unstructured":"no","targets":["method_input:create_namespace#/methods/create_namespace/args/additionalProperties"]},
"group#10447cd80e0dd045c8af217141f68c804cf794575431340ce35921fd4c37f31e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"10447cd80e0dd045c8af217141f68c804cf794575431340ce35921fd4c37f31e","unstructured":"yes","targets":["method_input:create_namespace#/methods/create_namespace/args/properties/config"]},
"group#b80341d5bd4f2831b643403fc7d5ce9937aac7c4611a9089fd8fe8787bed2678":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"b80341d5bd4f2831b643403fc7d5ce9937aac7c4611a9089fd8fe8787bed2678","unstructured":"no","targets":["method_input:create_namespace#/methods/create_namespace/args/properties/max_entries"]},
"group#7244a5bb87460c88da950e0ad1f35f66ba337a0b207c7425d9a356dcec7d49a5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7244a5bb87460c88da950e0ad1f35f66ba337a0b207c7425d9a356dcec7d49a5","unstructured":"yes","targets":["method_input:create_namespace#/methods/create_namespace/args/properties/name"]},
"group#5c892161fc49b963368ba241f22b6c4bc4f4c026940a650f1bfa4e256d30ba24":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5c892161fc49b963368ba241f22b6c4bc4f4c026940a650f1bfa4e256d30ba24","unstructured":"no","targets":["method_input:create_namespace#/methods/create_namespace/args/properties/read_only"]},
"group#b38575fe5ba0ca613fccc2070a9eac80b8cf68401c2b1f72c57c46ea8800eb9b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b38575fe5ba0ca613fccc2070a9eac80b8cf68401c2b1f72c57c46ea8800eb9b","unstructured":"yes","targets":["method_result:create_namespace#/methods/create_namespace/returns"]},
"group#c2d142e3162c943c1cad09d057ff6e64edf82dda8ef43123489363a4ad39a989":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c2d142e3162c943c1cad09d057ff6e64edf82dda8ef43123489363a4ad39a989","unstructured":"yes","targets":["method_result:create_namespace#/methods/create_namespace/returns/$defs/NamespaceInfo","method_result:query_namespace#/methods/query_namespace/returns/$defs/NamespaceInfo"]},
"group#ff797e38feb19dd070d988ceea808a20d4b420b06b41e2d5b3ffdc071ddd2141":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"ff797e38feb19dd070d988ceea808a20d4b420b06b41e2d5b3ffdc071ddd2141","unstructured":"no","targets":["method_result:create_namespace#/methods/create_namespace/returns/properties/created"]},
"group#64466aa8a887b524bda5806f540f325e51f970092e047ac0153b0d2f52b143bb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"64466aa8a887b524bda5806f540f325e51f970092e047ac0153b0d2f52b143bb","unstructured":"unresolved","targets":["method_result:create_namespace#/methods/create_namespace/returns/properties/namespace"]},
"group#ea6713ef0307321823ac75d1fe8c0fae01713d04848561483222c2bcaffe8b30":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ea6713ef0307321823ac75d1fe8c0fae01713d04848561483222c2bcaffe8b30","unstructured":"unresolved","targets":["method_input:delete_entry#/methods/delete_entry/args"]},
"group#03721dd4d6c363cb460f0eb875687c1457bc1154b32d0263cae686c4e943d8c7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"03721dd4d6c363cb460f0eb875687c1457bc1154b32d0263cae686c4e943d8c7","unstructured":"no","targets":["method_input:delete_entry#/methods/delete_entry/args/additionalProperties"]},
"group#1dc5327ac73359f0e239007cd4f54eaaea061052fa91e7f7c1be0213f0dbdada":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1dc5327ac73359f0e239007cd4f54eaaea061052fa91e7f7c1be0213f0dbdada","unstructured":"yes","targets":["method_input:delete_entry#/methods/delete_entry/args/properties/key"]},
"group#acc2537cc8fd2bbe80075a5a4dc58c91099a8f02cc3dfa7ff276a87aec20895e":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"acc2537cc8fd2bbe80075a5a4dc58c91099a8f02cc3dfa7ff276a87aec20895e","unstructured":"yes","targets":["method_input:delete_entry#/methods/delete_entry/args/properties/namespace"]},
"group#d0656a834d04f23d99e5760bb117f37791e2f56eb4808ce3406433721eeff648":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d0656a834d04f23d99e5760bb117f37791e2f56eb4808ce3406433721eeff648","unstructured":"yes","targets":["method_result:delete_entry#/methods/delete_entry/returns"]},
"group#da777853a355311e66231eb9c9fc7fb534c3a4212ce6c0c992005f69f59df19c":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"da777853a355311e66231eb9c9fc7fb534c3a4212ce6c0c992005f69f59df19c","unstructured":"yes","targets":["method_result:delete_entry#/methods/delete_entry/returns/properties/deleted_entry_id"]},
"group#5d38efd84d09a804a1801af738e43d3906d3bb7854b2ac70499ea8c7ed0711ba":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5d38efd84d09a804a1801af738e43d3906d3bb7854b2ac70499ea8c7ed0711ba","unstructured":"yes","targets":["method_input:delete_namespace#/methods/delete_namespace/args"]},
"group#fac6eb36349d248db8016a3511276b174e431333ce1338a981a1542e2573070f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fac6eb36349d248db8016a3511276b174e431333ce1338a981a1542e2573070f","unstructured":"no","targets":["method_input:delete_namespace#/methods/delete_namespace/args/additionalProperties"]},
"group#18d43b46a94e1190746415d99bd4df24590aba356d8ec2618a137c8eb67f9e09":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"18d43b46a94e1190746415d99bd4df24590aba356d8ec2618a137c8eb67f9e09","unstructured":"yes","targets":["method_input:delete_namespace#/methods/delete_namespace/args/properties/name"]},
"group#92f2522a53703b8b85398dc625f9a693b3c429caa7b0e06add3e8682ce259a9e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"92f2522a53703b8b85398dc625f9a693b3c429caa7b0e06add3e8682ce259a9e","unstructured":"unresolved","targets":["method_result:delete_namespace#/methods/delete_namespace/returns"]},
"group#621edb4db26515cead197f0d3fa878a951118d0b000940f96a1b0dea3d739f84":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"621edb4db26515cead197f0d3fa878a951118d0b000940f96a1b0dea3d739f84","unstructured":"no","targets":["method_result:delete_namespace#/methods/delete_namespace/returns/properties/deleted"]},
"group#3c1bedd6172f3a32059294f79b8298bbb443e4e070b2eed6881fc108af3d8a6d":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3c1bedd6172f3a32059294f79b8298bbb443e4e070b2eed6881fc108af3d8a6d","unstructured":"no","targets":["method_result:delete_namespace#/methods/delete_namespace/returns/properties/deleted_entries"]},
"group#9d6ab2a5d0787df34fca354751cd14133803a6398069443cf0c2a56532d6daf5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9d6ab2a5d0787df34fca354751cd14133803a6398069443cf0c2a56532d6daf5","unstructured":"unresolved","targets":["method_input:get_entry#/methods/get_entry/args"]},
"group#c4ed7d4d776fc0ba88c3adf4dd44d2bbeeef8941ac3065a3ff9f91a877ccd646":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c4ed7d4d776fc0ba88c3adf4dd44d2bbeeef8941ac3065a3ff9f91a877ccd646","unstructured":"no","targets":["method_input:get_entry#/methods/get_entry/args/additionalProperties"]},
"group#b25ce07bb6519b2e32542b9fd7cd089de7ac780a607c034037e87427d5a12847":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"b25ce07bb6519b2e32542b9fd7cd089de7ac780a607c034037e87427d5a12847","unstructured":"yes","targets":["method_input:get_entry#/methods/get_entry/args/properties/key"]},
"group#c543f9cffd64134d9c66ad3b673a0a9ab2f4e213113c59f241cedad8f926a750":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c543f9cffd64134d9c66ad3b673a0a9ab2f4e213113c59f241cedad8f926a750","unstructured":"yes","targets":["method_input:get_entry#/methods/get_entry/args/properties/namespace"]},
"group#3c023a6da545d7069c24b0737196e6d5c76bec4d936ede0629c4a23779ff3472":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3c023a6da545d7069c24b0737196e6d5c76bec4d936ede0629c4a23779ff3472","unstructured":"yes","targets":["method_result:get_entry#/methods/get_entry/returns"]},
"group#084436b36d519a61e48994393e9c88e8dd7f9e7499db7cf6d8287fc927707297":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"084436b36d519a61e48994393e9c88e8dd7f9e7499db7cf6d8287fc927707297","unstructured":"yes","targets":["method_result:get_entry#/methods/get_entry/returns/$defs/EntryInfo","method_result:insert_entry#/methods/insert_entry/returns/$defs/EntryInfo","method_result:update_entry#/methods/update_entry/returns/$defs/EntryInfo"]},
"group#ee3fb798d99b0b572fa251bff4b61bb87392267fa72afc8641eb039a81d6b436":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ee3fb798d99b0b572fa251bff4b61bb87392267fa72afc8641eb039a81d6b436","unstructured":"yes","targets":["method_result:get_entry#/methods/get_entry/returns/properties/entry"]},
"group#e40a03918f0a509c82cd721120fb99cf12d824e2e80ef19c6a31c7ffe9738649":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e40a03918f0a509c82cd721120fb99cf12d824e2e80ef19c6a31c7ffe9738649","unstructured":"yes","targets":["method_result:get_entry#/methods/get_entry/returns/properties/entry/anyOf/0"]},
"group#fba3ff284aec2e05c7ed8bae298f959b746a724ba910b3fb8d488494371208ce":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fba3ff284aec2e05c7ed8bae298f959b746a724ba910b3fb8d488494371208ce","unstructured":"no","targets":["method_result:get_entry#/methods/get_entry/returns/properties/entry/anyOf/1"]},
"group#8abc3b46a23746a9770d1ce08de738ac7a5ce5c547844c7b2267c4022ca00a7c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8abc3b46a23746a9770d1ce08de738ac7a5ce5c547844c7b2267c4022ca00a7c","unstructured":"yes","targets":["method_input:get_stats#/methods/get_stats/args"]},
"group#e15697eba45f9a3512c7315af6192d2c5a5a511f7134f0c929cbf31ef18d1064":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e15697eba45f9a3512c7315af6192d2c5a5a511f7134f0c929cbf31ef18d1064","unstructured":"yes","targets":["method_result:get_stats#/methods/get_stats/returns"]},
"group#bc5d047446dd0107e83f19697a3453b3b080239b3a538a4dc55ef34a840c7197":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"bc5d047446dd0107e83f19697a3453b3b080239b3a538a4dc55ef34a840c7197","unstructured":"unresolved","targets":["method_result:get_stats#/methods/get_stats/returns/$defs/NamespaceStats"]},
"group#6c0efe81bc2223a78a0eab81c7e2b2eb9eb328092a78e4616ed95c6239cbf8d8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6c0efe81bc2223a78a0eab81c7e2b2eb9eb328092a78e4616ed95c6239cbf8d8","unstructured":"yes","targets":["method_result:get_stats#/methods/get_stats/returns/properties/namespaces"]},
"group#967efbbd05da5630929639fb206074c0a7c6ac23d7e742f0a1a03590cff15d32":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"967efbbd05da5630929639fb206074c0a7c6ac23d7e742f0a1a03590cff15d32","unstructured":"unresolved","targets":["method_result:get_stats#/methods/get_stats/returns/properties/namespaces/items"]},
"group#2731cae6afd13f09c7b1dd6e3ee9b45bf3d664faf97004ad7d489aa8b7988b01":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"2731cae6afd13f09c7b1dd6e3ee9b45bf3d664faf97004ad7d489aa8b7988b01","unstructured":"no","targets":["method_result:get_stats#/methods/get_stats/returns/properties/total_entries"]},
"group#dd840d4da0633ff8c985d7362ab9d960c4abe599fa04f2ab1253763176f31652":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"dd840d4da0633ff8c985d7362ab9d960c4abe599fa04f2ab1253763176f31652","unstructured":"no","targets":["method_result:get_stats#/methods/get_stats/returns/properties/total_namespaces"]},
"group#f37e06d026cf632904f529519430e47d09f97786c129a29ad6214f65cc940bda":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f37e06d026cf632904f529519430e47d09f97786c129a29ad6214f65cc940bda","unstructured":"yes","targets":["method_input:insert_entry#/methods/insert_entry/args"]},
"group#65fef2c7410dacdc05c3119f658a12d0fe6c13e0a86e481729276f4dfd133042":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"65fef2c7410dacdc05c3119f658a12d0fe6c13e0a86e481729276f4dfd133042","unstructured":"no","targets":["method_input:insert_entry#/methods/insert_entry/args/additionalProperties"]},
"group#b733b50325e9dbd8fd81e023fb3d2af482a765f0e45fcac5647e78223cdb6f57":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"b733b50325e9dbd8fd81e023fb3d2af482a765f0e45fcac5647e78223cdb6f57","unstructured":"yes","targets":["method_input:insert_entry#/methods/insert_entry/args/properties/key"]},
"group#e00af3bba9dd5dc31eac8cbf7382e1385cd100bbd158a590a1bbf28de7a651ac":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e00af3bba9dd5dc31eac8cbf7382e1385cd100bbd158a590a1bbf28de7a651ac","unstructured":"yes","targets":["method_input:insert_entry#/methods/insert_entry/args/properties/namespace"]},
"group#c3f8c0c94ac3dad41d643ae2821faddeb2c43b493baa15ffaaf56fc5de3aa584":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_325","chunk_sha256":"736cf7a3fcb55526529cc068d418893c8f867b19068543a50984c110f5eb584b","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"content","source_fingerprint":"c3f8c0c94ac3dad41d643ae2821faddeb2c43b493baa15ffaaf56fc5de3aa584","unstructured":"yes","targets":["method_input:insert_entry#/methods/insert_entry/args/properties/value"]},
"group#7675dd5418d53b581c88f381999e71fff642168ab9ef79f04437b112d49e3fdc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7675dd5418d53b581c88f381999e71fff642168ab9ef79f04437b112d49e3fdc","unstructured":"yes","targets":["method_result:insert_entry#/methods/insert_entry/returns"]},
"group#4cf05adf89b1fd0f38f02163a2f782c838291c8e24c46b4a528ec1692b308f53":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4cf05adf89b1fd0f38f02163a2f782c838291c8e24c46b4a528ec1692b308f53","unstructured":"yes","targets":["method_result:insert_entry#/methods/insert_entry/returns/properties/entry"]},
"group#1053698cc0e846613e9f6ef84af25ba7024c22f111c1bb5999634a38e9ed4ae0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"1053698cc0e846613e9f6ef84af25ba7024c22f111c1bb5999634a38e9ed4ae0","unstructured":"no","targets":["method_result:insert_entry#/methods/insert_entry/returns/properties/entry_count"]},
"group#573fc4c9a48c7bce8ab264777f4d72da9ed79225aa021e4c6abbfc4cb664bea0":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"573fc4c9a48c7bce8ab264777f4d72da9ed79225aa021e4c6abbfc4cb664bea0","unstructured":"unresolved","targets":["method_input:query_namespace#/methods/query_namespace/args"]},
"group#444717b89e052af761d886fb126e309f012efe108a609b1af426730422de1e2d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"444717b89e052af761d886fb126e309f012efe108a609b1af426730422de1e2d","unstructured":"no","targets":["method_input:query_namespace#/methods/query_namespace/args/additionalProperties"]},
"group#13b4841ceed15ff36695b83c103298041bc73f0e46ebd14f9909f2d15942f098":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_174","chunk_sha256":"1299269ea94776efcdfb12941fbc444a687e582262e03760569ec1d192d19217","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"13b4841ceed15ff36695b83c103298041bc73f0e46ebd14f9909f2d15942f098","unstructured":"yes","targets":["method_input:query_namespace#/methods/query_namespace/args/properties/name"]},
"group#05b902e65ea2b39305c9ef47039fb027b69875b8ae87048e403e2e262c85a6cd":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_6378b427118371a868aa82ee_structured-v3_0","chunk_sha256":"a2846f8f3a6953482076169aa1d650a1567d03388304618144967eb923a46afd","source_sha256":"fdfbb6847f26abe30548c5fe29529444807c17c5749a231c30b3304f4ed45b01","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-to-policy/3b29242c6313395278dc521426e5ed301a3a12c8/go/docs/ocm/final-outputs/assessment-results.json","version_id":"ver_6378b427118371a868aa82ee"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"05b902e65ea2b39305c9ef47039fb027b69875b8ae87048e403e2e262c85a6cd","unstructured":"yes","targets":["method_result:query_namespace#/methods/query_namespace/returns"]},
"group#7b4d9688a116e3befe09aa448b0df30d632878f892b03ddf78d0e06a19a0e20f":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_240","chunk_sha256":"06e47a4e3d31b0405f7d45625bbfb15348b1c269ea9fbdb182abe12667437111","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"7b4d9688a116e3befe09aa448b0df30d632878f892b03ddf78d0e06a19a0e20f","unstructured":"unresolved","targets":["method_result:query_namespace#/methods/query_namespace/returns/properties/namespace"]},
"group#0691eb2ea45cad83113c3ac29f5f5104f7cbd911a006863123b57ea56665a84a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0691eb2ea45cad83113c3ac29f5f5104f7cbd911a006863123b57ea56665a84a","unstructured":"unresolved","targets":["method_result:query_namespace#/methods/query_namespace/returns/properties/namespace/anyOf/0"]},
"group#23deb979fd968cc92a543d7b7e8cc0e49e3f66281a71289113bf351d503802e3":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"23deb979fd968cc92a543d7b7e8cc0e49e3f66281a71289113bf351d503802e3","unstructured":"no","targets":["method_result:query_namespace#/methods/query_namespace/returns/properties/namespace/anyOf/1"]},
"group#a92e87f2326b7d6705d0cfd9ead487fbf668dca2bbefd6b507de615e6d441369":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a92e87f2326b7d6705d0cfd9ead487fbf668dca2bbefd6b507de615e6d441369","unstructured":"yes","targets":["method_input:update_entry#/methods/update_entry/args"]},
"group#497b7d3d472daf9d7466e771c8227e4f3128390b644c3bcdd6efee651d978fb2":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"497b7d3d472daf9d7466e771c8227e4f3128390b644c3bcdd6efee651d978fb2","unstructured":"no","targets":["method_input:update_entry#/methods/update_entry/args/additionalProperties"]},
"group#aa85bddc7b4e57c0e90e71536fd9ceee1e2afb4a6a79f3619a7800fc730bd95c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"aa85bddc7b4e57c0e90e71536fd9ceee1e2afb4a6a79f3619a7800fc730bd95c","unstructured":"yes","targets":["method_input:update_entry#/methods/update_entry/args/properties/key"]},
"group#d3ce373732598c25f3a6353bfd1925084e4129c7fedde67be0c913476b5888d7":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d3ce373732598c25f3a6353bfd1925084e4129c7fedde67be0c913476b5888d7","unstructured":"yes","targets":["method_input:update_entry#/methods/update_entry/args/properties/namespace"]},
"group#cb76748eeade0a9d6c0e53e5567a11191a8284bb5d15ee8404bc5aa198e64ac8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"cb76748eeade0a9d6c0e53e5567a11191a8284bb5d15ee8404bc5aa198e64ac8","unstructured":"yes","targets":["method_input:update_entry#/methods/update_entry/args/properties/value"]},
"group#5df0fcf65cd8f99bf0c3ab303ef2c59862f983c580bdb1210ab28fa4f912c0fb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5df0fcf65cd8f99bf0c3ab303ef2c59862f983c580bdb1210ab28fa4f912c0fb","unstructured":"yes","targets":["method_result:update_entry#/methods/update_entry/returns"]},
"group#49dc0276e2da096152688e6e318f70c48d46bee25665e95186dcddd8b344932e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"49dc0276e2da096152688e6e318f70c48d46bee25665e95186dcddd8b344932e","unstructured":"unresolved","targets":["method_result:update_entry#/methods/update_entry/returns/properties/entry"]},
"group#7bd7d98680648472b7f66a25a1cc1ecfee653b31fca1bd87d96697ba4439728f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7bd7d98680648472b7f66a25a1cc1ecfee653b31fca1bd87d96697ba4439728f","unstructured":"yes","targets":["method_result:update_entry#/methods/update_entry/returns/properties/previous_value"]}
}"####,
    }
}
// End source-owned Jev field context.
