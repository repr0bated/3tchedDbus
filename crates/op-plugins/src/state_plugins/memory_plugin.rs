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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"structural_metadata","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"f2845b2f1cb2e65b647d3243a3952ffdc0b8ceb72607e3e34bd4d29aaae1e35a","st":[57,750,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"application_component","ip":[30,970],"pii":[230,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"b80d15da66b22a0f7eb1430e2ad29e4db820513b04e7253680b6ccbc4a80045f","st":[24,470,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"d5c9fad474e1c3c920545cd1ed08b2f9d1dd2ee3402b7b908c75d7f4d230e2d4","st":[8,940,3],"unstructured":"no","semantic_type_hint":"count"} */ /// `None` means unbounded. Zero is rejected at creation.
    pub max_entries: Option<u64>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_a4bf287e6c75ef47a792e631_structured-v2_1846","chunk_sha256":"3f78cce19505bce4cd17867ab8f348b14477a6fa14d6ed0dfe5b755c52939975","source_sha256":"9324021d5d88aeb4ba8f52dd225321bbc64ccc52af0270f9c1b26f1be18ed8ea","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_a4bf287e6c75ef47a792e631"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":490,"context":"application_component"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"policy","source_fingerprint":"eb2d7316c618a4abb69580de6c8034241f886fbed9ef08c36b41c339a24b0522","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ pub read_only: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"structural_metadata","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"9dafc5ffad242621364bf636137035c96ab6c506a4cb561ceb1c1ea1941359f1","st":[8,980,3],"unstructured":"no","semantic_type_hint":"count"} */ pub entry_count: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"application_component","ip":[90,910],"pii":[310,690]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"ec8cf0474444c56739ff65a09d2efd43249bcfe72886f97c8304157791e61f2b","st":[70,490,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub config: JsonValue,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"structural_metadata","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"539f308e05e77cbde55565764bdb93155891fc7c501b564871406080de185f05","st":[68,960,1],"unstructured":"yes","semantic_type_hint":"timestamp"} */ pub created_at: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"structural_metadata","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"253b60ddf7880909909ed35fa370ed5465d2508602067852a6b546e8feadecab","st":[68,960,1],"unstructured":"yes","semantic_type_hint":"timestamp"} */ pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
pub struct EntryInfo {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"structural_metadata","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"485bc89c88c74735385de3c324ff34214775e1e744df9c1c2a8193e6b285d526","st":[57,650,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"structural_metadata","ip":[20,980],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5555d30ec037f6a50ef95cefb8090d7c0e39ec1cbfd0bd4b02d3650d1e880635","st":[57,480,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub namespace: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"structural_metadata","ip":[40,960],"pii":[270,740]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"be2d31a4acf750d65df97b24732480a168ba18fa85317139803345555dceb6a3","st":[57,530,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub key: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_177","chunk_sha256":"736cf7a3fcb55526529cc068d418893c8f867b19068543a50984c110f5eb584b","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":910,"context":"arbitrary_content"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"content","source_fingerprint":"707fa5671fee93a30e66df0b7c367335c8a29b06289f3fa8841d58a41d27af00","st":[6,990,3],"unstructured":"yes","semantic_type_hint":"content_payload"} */ pub value: JsonValue,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"structural_metadata","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"309c375c55b782b7d5bedd86d9936500619189a238cf703361715fc1346b09e8","st":[68,960,1],"unstructured":"yes","semantic_type_hint":"timestamp"} */ pub created_at: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"structural_metadata","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"a907ec54fac4fbefd0e0556699dd75d674ae913a97ef3c3048be66c149e476f6","st":[68,960,1],"unstructured":"yes","semantic_type_hint":"timestamp"} */ pub updated_at: String,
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":240,"context":"application_component","ip":[20,980],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"92116bb35368910f0de4954fa17510f51d3c8d00c9855f466e6369279204e957","st":[57,560,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":280,"context":"application_component","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"225b925c0a4e7552d32352a331ce6a230ad9da7cb700ec16e409548a4bf79b6b","st":[8,910,3],"unstructured":"no","semantic_type_hint":"count"} */ pub entries: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"application_component","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b7f748a01401bf9c6690416ee70029ac7ea432b28f494192db0502ae07bc2656","st":[8,900,3],"unstructured":"no","semantic_type_hint":"count"} */ pub max_entries: Option<u64>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"application_component","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3b8911d0797d2f7b9b7b70b24d8469f9ab786dd51afabbd21468b9840e3bc15e","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ pub read_only: bool,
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"5eaf32a26d041555597d208d42c4e7c29260c20d9d60c18fd6f72d2339f40cda","st":[62,880,3],"unstructured":"no","semantic_type_hint":"size"} */ /// Cozo does not report a reclaimed-byte delta.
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
"group#f2845b2f1cb2e65b647d3243a3952ffdc0b8ceb72607e3e34bd4d29aaae1e35a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"structural_metadata","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"f2845b2f1cb2e65b647d3243a3952ffdc0b8ceb72607e3e34bd4d29aaae1e35a","st":[57,750,3],"unstructured":"yes","targets":["method_result:create_namespace#/methods/create_namespace/returns/$defs/NamespaceInfo/properties/id","method_result:query_namespace#/methods/query_namespace/returns/$defs/NamespaceInfo/properties/id"]},
"group#b80d15da66b22a0f7eb1430e2ad29e4db820513b04e7253680b6ccbc4a80045f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"application_component","ip":[30,970],"pii":[230,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"b80d15da66b22a0f7eb1430e2ad29e4db820513b04e7253680b6ccbc4a80045f","st":[24,470,3],"unstructured":"yes","targets":["method_result:create_namespace#/methods/create_namespace/returns/$defs/NamespaceInfo/properties/name","method_result:query_namespace#/methods/query_namespace/returns/$defs/NamespaceInfo/properties/name"]},
"group#d5c9fad474e1c3c920545cd1ed08b2f9d1dd2ee3402b7b908c75d7f4d230e2d4":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"d5c9fad474e1c3c920545cd1ed08b2f9d1dd2ee3402b7b908c75d7f4d230e2d4","st":[8,940,3],"unstructured":"no","targets":["method_result:create_namespace#/methods/create_namespace/returns/$defs/NamespaceInfo/properties/max_entries","method_result:query_namespace#/methods/query_namespace/returns/$defs/NamespaceInfo/properties/max_entries"]},
"group#eb2d7316c618a4abb69580de6c8034241f886fbed9ef08c36b41c339a24b0522":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_a4bf287e6c75ef47a792e631_structured-v2_1846","chunk_sha256":"3f78cce19505bce4cd17867ab8f348b14477a6fa14d6ed0dfe5b755c52939975","source_sha256":"9324021d5d88aeb4ba8f52dd225321bbc64ccc52af0270f9c1b26f1be18ed8ea","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_a4bf287e6c75ef47a792e631"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":490,"context":"application_component"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"policy","source_fingerprint":"eb2d7316c618a4abb69580de6c8034241f886fbed9ef08c36b41c339a24b0522","st":[1,1000,3],"unstructured":"no","targets":["method_result:create_namespace#/methods/create_namespace/returns/$defs/NamespaceInfo/properties/read_only","method_result:query_namespace#/methods/query_namespace/returns/$defs/NamespaceInfo/properties/read_only"]},
"group#9dafc5ffad242621364bf636137035c96ab6c506a4cb561ceb1c1ea1941359f1":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"structural_metadata","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"9dafc5ffad242621364bf636137035c96ab6c506a4cb561ceb1c1ea1941359f1","st":[8,980,3],"unstructured":"no","targets":["method_result:create_namespace#/methods/create_namespace/returns/$defs/NamespaceInfo/properties/entry_count","method_result:query_namespace#/methods/query_namespace/returns/$defs/NamespaceInfo/properties/entry_count"]},
"group#ec8cf0474444c56739ff65a09d2efd43249bcfe72886f97c8304157791e61f2b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"application_component","ip":[90,910],"pii":[310,690]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"ec8cf0474444c56739ff65a09d2efd43249bcfe72886f97c8304157791e61f2b","st":[70,490,3],"unstructured":"yes","targets":["method_result:create_namespace#/methods/create_namespace/returns/$defs/NamespaceInfo/properties/config","method_result:query_namespace#/methods/query_namespace/returns/$defs/NamespaceInfo/properties/config"]},
"group#539f308e05e77cbde55565764bdb93155891fc7c501b564871406080de185f05":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"structural_metadata","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"539f308e05e77cbde55565764bdb93155891fc7c501b564871406080de185f05","st":[68,960,1],"unstructured":"yes","targets":["method_result:create_namespace#/methods/create_namespace/returns/$defs/NamespaceInfo/properties/created_at","method_result:query_namespace#/methods/query_namespace/returns/$defs/NamespaceInfo/properties/created_at"]},
"group#253b60ddf7880909909ed35fa370ed5465d2508602067852a6b546e8feadecab":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"structural_metadata","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"253b60ddf7880909909ed35fa370ed5465d2508602067852a6b546e8feadecab","st":[68,960,1],"unstructured":"yes","targets":["method_result:create_namespace#/methods/create_namespace/returns/$defs/NamespaceInfo/properties/updated_at","method_result:query_namespace#/methods/query_namespace/returns/$defs/NamespaceInfo/properties/updated_at"]},
"group#485bc89c88c74735385de3c324ff34214775e1e744df9c1c2a8193e6b285d526":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"structural_metadata","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"485bc89c88c74735385de3c324ff34214775e1e744df9c1c2a8193e6b285d526","st":[57,650,3],"unstructured":"yes","targets":["method_result:get_entry#/methods/get_entry/returns/$defs/EntryInfo/properties/id","method_result:insert_entry#/methods/insert_entry/returns/$defs/EntryInfo/properties/id","method_result:update_entry#/methods/update_entry/returns/$defs/EntryInfo/properties/id"]},
"group#5555d30ec037f6a50ef95cefb8090d7c0e39ec1cbfd0bd4b02d3650d1e880635":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"structural_metadata","ip":[20,980],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5555d30ec037f6a50ef95cefb8090d7c0e39ec1cbfd0bd4b02d3650d1e880635","st":[57,480,3],"unstructured":"yes","targets":["method_result:get_entry#/methods/get_entry/returns/$defs/EntryInfo/properties/namespace","method_result:insert_entry#/methods/insert_entry/returns/$defs/EntryInfo/properties/namespace","method_result:update_entry#/methods/update_entry/returns/$defs/EntryInfo/properties/namespace"]},
"group#be2d31a4acf750d65df97b24732480a168ba18fa85317139803345555dceb6a3":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"structural_metadata","ip":[40,960],"pii":[270,740]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"be2d31a4acf750d65df97b24732480a168ba18fa85317139803345555dceb6a3","st":[57,530,3],"unstructured":"yes","targets":["method_result:get_entry#/methods/get_entry/returns/$defs/EntryInfo/properties/key","method_result:insert_entry#/methods/insert_entry/returns/$defs/EntryInfo/properties/key","method_result:update_entry#/methods/update_entry/returns/$defs/EntryInfo/properties/key"]},
"group#707fa5671fee93a30e66df0b7c367335c8a29b06289f3fa8841d58a41d27af00":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_177","chunk_sha256":"736cf7a3fcb55526529cc068d418893c8f867b19068543a50984c110f5eb584b","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":910,"context":"arbitrary_content"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"content","source_fingerprint":"707fa5671fee93a30e66df0b7c367335c8a29b06289f3fa8841d58a41d27af00","st":[6,990,3],"unstructured":"yes","targets":["method_result:get_entry#/methods/get_entry/returns/$defs/EntryInfo/properties/value","method_result:insert_entry#/methods/insert_entry/returns/$defs/EntryInfo/properties/value","method_result:update_entry#/methods/update_entry/returns/$defs/EntryInfo/properties/value"]},
"group#309c375c55b782b7d5bedd86d9936500619189a238cf703361715fc1346b09e8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"structural_metadata","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"309c375c55b782b7d5bedd86d9936500619189a238cf703361715fc1346b09e8","st":[68,960,1],"unstructured":"yes","targets":["method_result:get_entry#/methods/get_entry/returns/$defs/EntryInfo/properties/created_at","method_result:insert_entry#/methods/insert_entry/returns/$defs/EntryInfo/properties/created_at","method_result:update_entry#/methods/update_entry/returns/$defs/EntryInfo/properties/created_at"]},
"group#a907ec54fac4fbefd0e0556699dd75d674ae913a97ef3c3048be66c149e476f6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"structural_metadata","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"a907ec54fac4fbefd0e0556699dd75d674ae913a97ef3c3048be66c149e476f6","st":[68,960,1],"unstructured":"yes","targets":["method_result:get_entry#/methods/get_entry/returns/$defs/EntryInfo/properties/updated_at","method_result:insert_entry#/methods/insert_entry/returns/$defs/EntryInfo/properties/updated_at","method_result:update_entry#/methods/update_entry/returns/$defs/EntryInfo/properties/updated_at"]},
"group#92116bb35368910f0de4954fa17510f51d3c8d00c9855f466e6369279204e957":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":240,"context":"application_component","ip":[20,980],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"92116bb35368910f0de4954fa17510f51d3c8d00c9855f466e6369279204e957","st":[57,560,3],"unstructured":"yes","targets":["method_result:get_stats#/methods/get_stats/returns/$defs/NamespaceStats/properties/name"]},
"group#225b925c0a4e7552d32352a331ce6a230ad9da7cb700ec16e409548a4bf79b6b":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":280,"context":"application_component","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"225b925c0a4e7552d32352a331ce6a230ad9da7cb700ec16e409548a4bf79b6b","st":[8,910,3],"unstructured":"no","targets":["method_result:get_stats#/methods/get_stats/returns/$defs/NamespaceStats/properties/entries"]},
"group#b7f748a01401bf9c6690416ee70029ac7ea432b28f494192db0502ae07bc2656":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"application_component","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b7f748a01401bf9c6690416ee70029ac7ea432b28f494192db0502ae07bc2656","st":[8,900,3],"unstructured":"no","targets":["method_result:get_stats#/methods/get_stats/returns/$defs/NamespaceStats/properties/max_entries"]},
"group#3b8911d0797d2f7b9b7b70b24d8469f9ab786dd51afabbd21468b9840e3bc15e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"application_component","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3b8911d0797d2f7b9b7b70b24d8469f9ab786dd51afabbd21468b9840e3bc15e","st":[1,1000,3],"unstructured":"no","targets":["method_result:get_stats#/methods/get_stats/returns/$defs/NamespaceStats/properties/read_only"]},
"group#5eaf32a26d041555597d208d42c4e7c29260c20d9d60c18fd6f72d2339f40cda":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"5eaf32a26d041555597d208d42c4e7c29260c20d9d60c18fd6f72d2339f40cda","st":[62,880,3],"unstructured":"no","targets":["method_result:compact#/methods/compact/returns/properties/reclaimed_bytes"]},
"group#d0b230f17a9bb26df684ae5789027f23befb71e505cbdf2be964b263175a6fbb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"application_component","ip":[20,980],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"d0b230f17a9bb26df684ae5789027f23befb71e505cbdf2be964b263175a6fbb","st":[66,570,3],"unstructured":"yes","targets":["state#/fields/backend"]},
"group#a109b6bd57d009e607b539edee8ce5b0b68be0abdcae59531e05b5f3620881fa":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"identity_access","ip":[20,980],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a109b6bd57d009e607b539edee8ce5b0b68be0abdcae59531e05b5f3620881fa","st":[66,630,3],"unstructured":"yes","targets":["state#/fields/isolation"]},
"group#cfb026ca82fe462c07debd75546059bdac6616721c3110f07e309e3451de8c0c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"code_schema","ip":[20,980],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cfb026ca82fe462c07debd75546059bdac6616721c3110f07e309e3451de8c0c","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:clear_namespace#/methods/clear_namespace/args"]},
"group#35525feabebac14c715bab3923403d19ca095e88776a2d427a2d6adb3fa2b4a5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"code_schema","ip":[20,980],"pii":[170,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"35525feabebac14c715bab3923403d19ca095e88776a2d427a2d6adb3fa2b4a5","st":[58,1000,2],"unstructured":"no","targets":["method_input:clear_namespace#/methods/clear_namespace/args/additionalProperties"]},
"group#260f08725583e6e9b862862327b8ad2ebc35613970b5555b665c415ca30dbd59":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":220,"context":"application_component","ip":[30,980],"pii":[270,740]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"260f08725583e6e9b862862327b8ad2ebc35613970b5555b665c415ca30dbd59","st":[57,390,3],"unstructured":"yes","targets":["method_input:clear_namespace#/methods/clear_namespace/args/properties/name"]},
"group#32b5b125587e5e1fdd6cc6dc8e118ea0fc3b7fb32e4882ba24bc14b6775e3c39":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"code_schema","ip":[20,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"32b5b125587e5e1fdd6cc6dc8e118ea0fc3b7fb32e4882ba24bc14b6775e3c39","st":[65,1000,2],"unstructured":"yes","targets":["method_result:clear_namespace#/methods/clear_namespace/returns"]},
"group#aaebeaf2e4b2408e8d6535f885b5273093ef73bd4ec6a6cf9f5619289ea9ede3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":280,"context":"workflow_operation","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"aaebeaf2e4b2408e8d6535f885b5273093ef73bd4ec6a6cf9f5619289ea9ede3","st":[8,980,3],"unstructured":"no","targets":["method_result:clear_namespace#/methods/clear_namespace/returns/properties/deleted_entries"]},
"group#5ad5663ad91b0ade4d95a4fac20ddf3d74870d8c09895af83c978acb62e033c4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"structural_metadata","ip":[20,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5ad5663ad91b0ade4d95a4fac20ddf3d74870d8c09895af83c978acb62e033c4","st":[65,1000,2],"unstructured":"yes","targets":["method_input:compact#/methods/compact/args"]},
"group#77341086ee0ab0a3dd4bdc2c331ed8698473f6c4175aa74b0f0e3f776436e759":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"structural_metadata","ip":[20,980],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"77341086ee0ab0a3dd4bdc2c331ed8698473f6c4175aa74b0f0e3f776436e759","st":[65,1000,2],"unstructured":"yes","targets":["method_result:compact#/methods/compact/returns"]},
"group#005d6323657d242f5ca92c8c51f4782f3349a537bdd1d48536dee23a0620c087":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":260,"context":"infrastructure","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"005d6323657d242f5ca92c8c51f4782f3349a537bdd1d48536dee23a0620c087","st":[68,930,3],"unstructured":"yes","targets":["method_result:compact#/methods/compact/returns/properties/compacted_at"]},
"group#649ddec58f7fc373408ca2899f70877ca33ff9dd183f50aef3a8d62fafa81d23":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":210,"context":"infrastructure","ip":[20,980],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"649ddec58f7fc373408ca2899f70877ca33ff9dd183f50aef3a8d62fafa81d23","st":[66,500,3],"unstructured":"yes","targets":["method_result:compact#/methods/compact/returns/properties/scope"]},
"group#96b0774cf7d163059c9b1bddc8bf8f559b108e0749a19d280a55587a5fdff3a8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":220,"context":"code_schema","ip":[70,930],"pii":[260,740]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"96b0774cf7d163059c9b1bddc8bf8f559b108e0749a19d280a55587a5fdff3a8","st":[65,1000,2],"unstructured":"yes","targets":["method_input:create_namespace#/methods/create_namespace/args"]},
"group#7c23a189f98adbb402552d481fd4d9e5b8c4b972272f829767db943f376668fd":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"code_schema","ip":[30,980],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7c23a189f98adbb402552d481fd4d9e5b8c4b972272f829767db943f376668fd","st":[58,1000,2],"unstructured":"no","targets":["method_input:create_namespace#/methods/create_namespace/args/additionalProperties"]},
"group#4431e398e0c542d6b5cfbc547d97155840df71fb597de01afa7fcfda0592ee90":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"application_component","ip":[70,930],"pii":[190,810]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"4431e398e0c542d6b5cfbc547d97155840df71fb597de01afa7fcfda0592ee90","st":[70,770,3],"unstructured":"yes","targets":["method_input:create_namespace#/methods/create_namespace/args/properties/config"]},
"group#44afc74c23b7f995e25652d30cf640c6da5b48389ddce6db683c2544a3fe2568":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"44afc74c23b7f995e25652d30cf640c6da5b48389ddce6db683c2544a3fe2568","st":[8,940,3],"unstructured":"no","targets":["method_input:create_namespace#/methods/create_namespace/args/properties/max_entries"]},
"group#27a4448fb7eb99e35256cbf3e7fd7362dfe6e9f29ecb8cb2fc3bf7cc6793e4a3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"application_component","ip":[60,950],"pii":[250,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"27a4448fb7eb99e35256cbf3e7fd7362dfe6e9f29ecb8cb2fc3bf7cc6793e4a3","st":[57,390,3],"unstructured":"yes","targets":["method_input:create_namespace#/methods/create_namespace/args/properties/name"]},
"group#ef528fc27cf8b562498bef0ee4bf38bc63c26766dc25cbfce9f6f66ea97d0b41":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ef528fc27cf8b562498bef0ee4bf38bc63c26766dc25cbfce9f6f66ea97d0b41","st":[1,1000,3],"unstructured":"no","targets":["method_input:create_namespace#/methods/create_namespace/args/properties/read_only"]},
"group#0a70eb9355d192f34acf231844694765dff3344babaa89bb932155dcb1e1260d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"code_schema","ip":[40,970],"pii":[230,770]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0a70eb9355d192f34acf231844694765dff3344babaa89bb932155dcb1e1260d","st":[65,1000,2],"unstructured":"yes","targets":["method_result:create_namespace#/methods/create_namespace/returns"]},
"group#c9aa624d53369f65eb835f79429099fd9f13b104644339dec1d11574d41c7524":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"code_schema","ip":[30,980],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c9aa624d53369f65eb835f79429099fd9f13b104644339dec1d11574d41c7524","st":[65,940,3],"unstructured":"yes","targets":["method_result:create_namespace#/methods/create_namespace/returns/$defs/NamespaceInfo","method_result:query_namespace#/methods/query_namespace/returns/$defs/NamespaceInfo"]},
"group#ab4b35bbea89b940e92a31a5e3180caeaaa88ab0cb62725fca1579aa2f8b8bf7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":280,"context":"workflow_operation","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"ab4b35bbea89b940e92a31a5e3180caeaaa88ab0cb62725fca1579aa2f8b8bf7","st":[1,1000,3],"unstructured":"no","targets":["method_result:create_namespace#/methods/create_namespace/returns/properties/created"]},
"group#decde7607cfcfeebfacca88e050305364cedc84a833d9b3fa6d1692cc1188290":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"application_component","ip":[50,960],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"decde7607cfcfeebfacca88e050305364cedc84a833d9b3fa6d1692cc1188290","st":[65,760,3],"unstructured":"unresolved","targets":["method_result:create_namespace#/methods/create_namespace/returns/properties/namespace"]},
"group#df26dfe464e0393b225507084d8004f3c0ebd7dbe12714a4ef42e5ffd7018317":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"code_schema","ip":[40,960],"pii":[360,630]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"df26dfe464e0393b225507084d8004f3c0ebd7dbe12714a4ef42e5ffd7018317","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:delete_entry#/methods/delete_entry/args"]},
"group#e4337f0c3895b69dea2d44888f1e7a4f9bc305034c84fd7b80aee1d18b4581f6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"code_schema","ip":[10,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e4337f0c3895b69dea2d44888f1e7a4f9bc305034c84fd7b80aee1d18b4581f6","st":[58,1000,2],"unstructured":"no","targets":["method_input:delete_entry#/methods/delete_entry/args/additionalProperties"]},
"group#a76183de2fde372048bd7e7113be3814e25df327780160b43cf2f4c70ad2ef62":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"structural_metadata","ip":[40,970],"pii":[280,730]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a76183de2fde372048bd7e7113be3814e25df327780160b43cf2f4c70ad2ef62","st":[57,540,3],"unstructured":"yes","targets":["method_input:delete_entry#/methods/delete_entry/args/properties/key"]},
"group#f3ef5c3ac31440db72e4b30be462af7a1b3d60fd7d21a50469cc8cb583db596b":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"structural_metadata","ip":[30,980],"pii":[170,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f3ef5c3ac31440db72e4b30be462af7a1b3d60fd7d21a50469cc8cb583db596b","st":[57,430,3],"unstructured":"yes","targets":["method_input:delete_entry#/methods/delete_entry/args/properties/namespace"]},
"group#22436b929ca04347db2212a227dde9e56022c8277d0f71a23571a47a9c488846":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"structural_metadata","ip":[40,970],"pii":[240,770]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"22436b929ca04347db2212a227dde9e56022c8277d0f71a23571a47a9c488846","st":[65,1000,2],"unstructured":"yes","targets":["method_result:delete_entry#/methods/delete_entry/returns"]},
"group#e7a4729490cc56e6923bcef5eade036b2368ceaea87d439766c118d9cd43502f":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"structural_metadata","ip":[10,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e7a4729490cc56e6923bcef5eade036b2368ceaea87d439766c118d9cd43502f","st":[57,750,3],"unstructured":"yes","targets":["method_result:delete_entry#/methods/delete_entry/returns/properties/deleted_entry_id"]},
"group#db9a8a989c876618541d67a314b96d3d464c30ed746b9fc14141091801734b06":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"code_schema","ip":[20,980],"pii":[240,770]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"db9a8a989c876618541d67a314b96d3d464c30ed746b9fc14141091801734b06","st":[65,1000,2],"unstructured":"yes","targets":["method_input:delete_namespace#/methods/delete_namespace/args"]},
"group#240b4d1434cfe2fdcb92eebf029f11c9fda2508b8749212d1ba6e1a301ffda05":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"code_schema","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"240b4d1434cfe2fdcb92eebf029f11c9fda2508b8749212d1ba6e1a301ffda05","st":[58,1000,2],"unstructured":"no","targets":["method_input:delete_namespace#/methods/delete_namespace/args/additionalProperties"]},
"group#19f1171e0135108eccc45908912dc60d396d34e1f2e54bde133c5a05879d6dfb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"code_schema","ip":[30,970],"pii":[250,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"19f1171e0135108eccc45908912dc60d396d34e1f2e54bde133c5a05879d6dfb","st":[24,560,3],"unstructured":"yes","targets":["method_input:delete_namespace#/methods/delete_namespace/args/properties/name"]},
"group#3e4a1541ff3f289ae34bc8a2d63db30f83b8c62e44748618426352124fc9c756":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"code_schema","ip":[30,970],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3e4a1541ff3f289ae34bc8a2d63db30f83b8c62e44748618426352124fc9c756","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:delete_namespace#/methods/delete_namespace/returns"]},
"group#d42f7e3c86412f8169194aec14f08ab8f40be2b8a7502bdbe45fac09fe29269d":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"workflow_operation","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"d42f7e3c86412f8169194aec14f08ab8f40be2b8a7502bdbe45fac09fe29269d","st":[1,1000,3],"unstructured":"no","targets":["method_result:delete_namespace#/methods/delete_namespace/returns/properties/deleted"]},
"group#93c3b9cf931a54861d17f7aadb5fa67f17dd7978b97f4e4f8cd963306e7052d8":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"structural_metadata","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"93c3b9cf931a54861d17f7aadb5fa67f17dd7978b97f4e4f8cd963306e7052d8","st":[8,990,3],"unstructured":"no","targets":["method_result:delete_namespace#/methods/delete_namespace/returns/properties/deleted_entries"]},
"group#1fb49348c4dbc2c7bb52321802cf80de39e4ec84bce916813dafee636fa54ded":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"code_schema","ip":[30,980],"pii":[220,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1fb49348c4dbc2c7bb52321802cf80de39e4ec84bce916813dafee636fa54ded","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:get_entry#/methods/get_entry/args"]},
"group#788e7dc40803dc67630a1e928d909087effce2f75c8605634fa18f52f347575d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"code_schema","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"788e7dc40803dc67630a1e928d909087effce2f75c8605634fa18f52f347575d","st":[58,1000,2],"unstructured":"no","targets":["method_input:get_entry#/methods/get_entry/args/additionalProperties"]},
"group#fc7316770504cbd42d298698cc44e635d8e6d9257dfdfcdba87e975fefd46bc4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[40,960],"pii":[320,690]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"fc7316770504cbd42d298698cc44e635d8e6d9257dfdfcdba87e975fefd46bc4","st":[24,520,3],"unstructured":"yes","targets":["method_input:get_entry#/methods/get_entry/args/properties/key"]},
"group#191759f435ce408a5cc806fdf8d9c270d0a72cd4b39246283578534e6ab42efd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"structural_metadata","ip":[30,970],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"191759f435ce408a5cc806fdf8d9c270d0a72cd4b39246283578534e6ab42efd","st":[24,520,3],"unstructured":"yes","targets":["method_input:get_entry#/methods/get_entry/args/properties/namespace"]},
"group#efd38ee10d9439a93830199d2657573812ded3e9472a15ad24f82ae1edc55f2d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"code_schema","ip":[50,950],"pii":[530,460]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"efd38ee10d9439a93830199d2657573812ded3e9472a15ad24f82ae1edc55f2d","st":[65,1000,2],"unstructured":"yes","targets":["method_result:get_entry#/methods/get_entry/returns"]},
"group#a1ea1b0cdd28dbf550b7ede8f75e2bc4f9e0cd9e19c7afd495a97e0be98b2859":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"code_schema","ip":[40,960],"pii":[360,660]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a1ea1b0cdd28dbf550b7ede8f75e2bc4f9e0cd9e19c7afd495a97e0be98b2859","st":[65,920,3],"unstructured":"yes","targets":["method_result:get_entry#/methods/get_entry/returns/$defs/EntryInfo","method_result:insert_entry#/methods/insert_entry/returns/$defs/EntryInfo","method_result:update_entry#/methods/update_entry/returns/$defs/EntryInfo"]},
"group#5f1349ce048de43626bf3c22e3cf652bb54c71f93376574c29eeb5dbe2438142":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"code_schema","ip":[70,930],"pii":[490,520]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5f1349ce048de43626bf3c22e3cf652bb54c71f93376574c29eeb5dbe2438142","st":[65,770,3],"unstructured":"yes","targets":["method_result:get_entry#/methods/get_entry/returns/properties/entry"]},
"group#bd53d401c0af9c9668fd384e18eb2eb4a4622494d81e3c31179707b5eca49eea":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"code_schema","ip":[40,960],"pii":[360,650]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bd53d401c0af9c9668fd384e18eb2eb4a4622494d81e3c31179707b5eca49eea","st":[59,1000,2],"unstructured":"yes","targets":["method_result:get_entry#/methods/get_entry/returns/properties/entry/anyOf/0"]},
"group#699030c3b907896270dfa18e3339427088109f988f85716b4e46ca6a649c579a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"code_schema","ip":[20,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"699030c3b907896270dfa18e3339427088109f988f85716b4e46ca6a649c579a","st":[40,1000,2],"unstructured":"no","targets":["method_result:get_entry#/methods/get_entry/returns/properties/entry/anyOf/1"]},
"group#384905bb6892123d925e781241502137b0658eba7f27a0e9ce4d4656257659e3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"code_schema","ip":[10,990],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"384905bb6892123d925e781241502137b0658eba7f27a0e9ce4d4656257659e3","st":[65,1000,2],"unstructured":"yes","targets":["method_input:get_stats#/methods/get_stats/args"]},
"group#dfc8a75d3e1477246f4ffa3765f4165e0e3c516deb12141e2e7145ead8c02918":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"code_schema","ip":[40,970],"pii":[290,710]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"dfc8a75d3e1477246f4ffa3765f4165e0e3c516deb12141e2e7145ead8c02918","st":[65,1000,2],"unstructured":"yes","targets":["method_result:get_stats#/methods/get_stats/returns"]},
"group#dc93de2ad701524a5f1e144bf14379febe98dfc1a00e722a3782ea7227d10737":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"code_schema","ip":[20,980],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"dc93de2ad701524a5f1e144bf14379febe98dfc1a00e722a3782ea7227d10737","st":[65,940,3],"unstructured":"unresolved","targets":["method_result:get_stats#/methods/get_stats/returns/$defs/NamespaceStats"]},
"group#a7737f763eda06fe47744a85d0f3acac490520f8b6c5485ccd60d39e6ea9bf30":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"structural_metadata","ip":[20,980],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a7737f763eda06fe47744a85d0f3acac490520f8b6c5485ccd60d39e6ea9bf30","st":[3,990,3],"unstructured":"yes","targets":["method_result:get_stats#/methods/get_stats/returns/properties/namespaces"]},
"group#db5cf9d383cf5f9593d1fe7b92442c2e5391a8f8df123c0c763e8966dca945f7":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"structural_metadata","ip":[30,980],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"db5cf9d383cf5f9593d1fe7b92442c2e5391a8f8df123c0c763e8966dca945f7","st":[59,1000,2],"unstructured":"unresolved","targets":["method_result:get_stats#/methods/get_stats/returns/properties/namespaces/items"]},
"group#d11590efd700c313a399f6cf74b768c8b76ec9fa33462debef7669231106b992":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"structural_metadata","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"d11590efd700c313a399f6cf74b768c8b76ec9fa33462debef7669231106b992","st":[8,940,3],"unstructured":"no","targets":["method_result:get_stats#/methods/get_stats/returns/properties/total_entries"]},
"group#a0794320d5f098bee94cf6b07e28270ca72159cedafb51798a9caa79312044f6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"structural_metadata","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"a0794320d5f098bee94cf6b07e28270ca72159cedafb51798a9caa79312044f6","st":[8,920,3],"unstructured":"no","targets":["method_result:get_stats#/methods/get_stats/returns/properties/total_namespaces"]},
"group#0482d6ba40d881473d55a9aba97a9b1ff23b5e013ac00c5483965311ac48b33d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"code_schema","ip":[50,960],"pii":[490,520]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0482d6ba40d881473d55a9aba97a9b1ff23b5e013ac00c5483965311ac48b33d","st":[65,1000,2],"unstructured":"yes","targets":["method_input:insert_entry#/methods/insert_entry/args"]},
"group#9eaa6a8d8a397686cd5e837375a917bdadc6509e1ac27aa85d4d6a2faa3fc3a5":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"code_schema","ip":[50,950],"pii":[210,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9eaa6a8d8a397686cd5e837375a917bdadc6509e1ac27aa85d4d6a2faa3fc3a5","st":[58,1000,2],"unstructured":"no","targets":["method_input:insert_entry#/methods/insert_entry/args/additionalProperties"]},
"group#61083acdb5931d254a5a719134a0d5d5fac1d2f6410d597959c2951365094f68":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"structural_metadata","ip":[40,960],"pii":[370,640]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"61083acdb5931d254a5a719134a0d5d5fac1d2f6410d597959c2951365094f68","st":[24,560,3],"unstructured":"yes","targets":["method_input:insert_entry#/methods/insert_entry/args/properties/key"]},
"group#fa980a438b9eb66ca057de06276b773311431681fcf6fba2613567a45c277e4a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"structural_metadata","ip":[20,980],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fa980a438b9eb66ca057de06276b773311431681fcf6fba2613567a45c277e4a","st":[24,540,3],"unstructured":"yes","targets":["method_input:insert_entry#/methods/insert_entry/args/properties/namespace"]},
"group#7ae2ca2ca8124a41ad026d9a847fdbd85cbcaa33b0eb54aaeee6342071f9094a":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_325","chunk_sha256":"736cf7a3fcb55526529cc068d418893c8f867b19068543a50984c110f5eb584b","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":890,"context":"arbitrary_content"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"content","source_fingerprint":"7ae2ca2ca8124a41ad026d9a847fdbd85cbcaa33b0eb54aaeee6342071f9094a","st":[6,980,3],"unstructured":"yes","targets":["method_input:insert_entry#/methods/insert_entry/args/properties/value"]},
"group#cfbc1232d592a49bb39dfd31b7b97249ab2b34abc096689d2fd8c7b5d2ed7915":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"code_schema","ip":[50,950],"pii":[350,670]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"cfbc1232d592a49bb39dfd31b7b97249ab2b34abc096689d2fd8c7b5d2ed7915","st":[65,1000,2],"unstructured":"yes","targets":["method_result:insert_entry#/methods/insert_entry/returns"]},
"group#3ed01ee3f26f72fded50d0d9a70bc80d36d8a2253e8959505efe858bab05eea3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"code_schema","ip":[70,940],"pii":[380,620]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3ed01ee3f26f72fded50d0d9a70bc80d36d8a2253e8959505efe858bab05eea3","st":[65,750,3],"unstructured":"yes","targets":["method_result:insert_entry#/methods/insert_entry/returns/properties/entry"]},
"group#c5684c74c5c6f83363cc12c880cba93ecbc54efe27008b2c4441f84ebc85970c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"structural_metadata","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"c5684c74c5c6f83363cc12c880cba93ecbc54efe27008b2c4441f84ebc85970c","st":[8,960,3],"unstructured":"no","targets":["method_result:insert_entry#/methods/insert_entry/returns/properties/entry_count"]},
"group#bef3da473d6fb549f040e8a36711e968565ff24e3018d3a8e1cee754c11c9ca2":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"code_schema","ip":[50,950],"pii":[180,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"bef3da473d6fb549f040e8a36711e968565ff24e3018d3a8e1cee754c11c9ca2","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:query_namespace#/methods/query_namespace/args"]},
"group#176859ce6037393042f1f6161a80511621708f48dbea33a9f465e811883b6bdf":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"code_schema","ip":[30,980],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"176859ce6037393042f1f6161a80511621708f48dbea33a9f465e811883b6bdf","st":[58,1000,2],"unstructured":"no","targets":["method_input:query_namespace#/methods/query_namespace/args/additionalProperties"]},
"group#0b61441316440bedc4aec34f6b7c29f37b6990b437269c616caf46e35b52d7aa":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_174","chunk_sha256":"1299269ea94776efcdfb12941fbc444a687e582262e03760569ec1d192d19217","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"0b61441316440bedc4aec34f6b7c29f37b6990b437269c616caf46e35b52d7aa","st":[24,640,3],"unstructured":"yes","targets":["method_input:query_namespace#/methods/query_namespace/args/properties/name"]},
"group#3d0ee0d3af4f42676600f3252a5a4368d2e3578bbb080451497683c73db18137":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_6378b427118371a868aa82ee_structured-v3_0","chunk_sha256":"a2846f8f3a6953482076169aa1d650a1567d03388304618144967eb923a46afd","source_sha256":"fdfbb6847f26abe30548c5fe29529444807c17c5749a231c30b3304f4ed45b01","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-to-policy/3b29242c6313395278dc521426e5ed301a3a12c8/go/docs/ocm/final-outputs/assessment-results.json","version_id":"ver_6378b427118371a868aa82ee"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"3d0ee0d3af4f42676600f3252a5a4368d2e3578bbb080451497683c73db18137","st":[65,1000,2],"unstructured":"yes","targets":["method_result:query_namespace#/methods/query_namespace/returns"]},
"group#45806d4ee9d4a1cc48cd2465f58fb8321f8d5576c79d80e8a1191325b06b5fdd":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_240","chunk_sha256":"06e47a4e3d31b0405f7d45625bbfb15348b1c269ea9fbdb182abe12667437111","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":440,"context":"code_schema"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"45806d4ee9d4a1cc48cd2465f58fb8321f8d5576c79d80e8a1191325b06b5fdd","st":[65,370,3],"unstructured":"unresolved","targets":["method_result:query_namespace#/methods/query_namespace/returns/properties/namespace"]},
"group#d7238040df0ac9f6db7f1be8ce1f2dd7c918b773c2b8cb91f27614666a1786e5":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"code_schema","ip":[30,980],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d7238040df0ac9f6db7f1be8ce1f2dd7c918b773c2b8cb91f27614666a1786e5","st":[59,1000,2],"unstructured":"unresolved","targets":["method_result:query_namespace#/methods/query_namespace/returns/properties/namespace/anyOf/0"]},
"group#b593e3136937643286f8fefbb0c315bf3a6d0f02cbe031a8faf9a55b98213c8a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"code_schema","ip":[20,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b593e3136937643286f8fefbb0c315bf3a6d0f02cbe031a8faf9a55b98213c8a","st":[40,1000,2],"unstructured":"no","targets":["method_result:query_namespace#/methods/query_namespace/returns/properties/namespace/anyOf/1"]},
"group#693b726b2e30344b1ec6d7ff44557768eb9ba323ef54b16e1e8036145a99d0cb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"code_schema","ip":[100,900],"pii":[610,580]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"693b726b2e30344b1ec6d7ff44557768eb9ba323ef54b16e1e8036145a99d0cb","st":[65,1000,2],"unstructured":"yes","targets":["method_input:update_entry#/methods/update_entry/args"]},
"group#c122582ec0ebbba7d2b547de80683ae5b23102a68e611e2de61654d44e4e33c6":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"code_schema","ip":[30,970],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c122582ec0ebbba7d2b547de80683ae5b23102a68e611e2de61654d44e4e33c6","st":[58,1000,2],"unstructured":"no","targets":["method_input:update_entry#/methods/update_entry/args/additionalProperties"]},
"group#2c4dcaf6035ee145f301040537f4844802f9a13087459974bc2ea45d80c9f955":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"structural_metadata","ip":[50,960],"pii":[320,690]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"2c4dcaf6035ee145f301040537f4844802f9a13087459974bc2ea45d80c9f955","st":[24,540,3],"unstructured":"yes","targets":["method_input:update_entry#/methods/update_entry/args/properties/key"]},
"group#b7ac65f5f126b32afe96a747df4778cd34b6381e471e532a05f1f8c6e5a4eac7":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"structural_metadata","ip":[30,970],"pii":[170,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b7ac65f5f126b32afe96a747df4778cd34b6381e471e532a05f1f8c6e5a4eac7","st":[24,450,3],"unstructured":"yes","targets":["method_input:update_entry#/methods/update_entry/args/properties/namespace"]},
"group#3c5a088068355806e147a9ef24885225b09f4694a0958413cae0966c6c1166d4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"arbitrary_content","ip":[140,860],"pii":[720,690]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"3c5a088068355806e147a9ef24885225b09f4694a0958413cae0966c6c1166d4","st":[6,990,3],"unstructured":"yes","targets":["method_input:update_entry#/methods/update_entry/args/properties/value"]},
"group#67293f41a1203b929dc940ef1303473a822b982bfbc27ae53c9831b12fd8ae3d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"structural_metadata","ip":[30,970],"pii":[570,500]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"67293f41a1203b929dc940ef1303473a822b982bfbc27ae53c9831b12fd8ae3d","st":[65,1000,2],"unstructured":"yes","targets":["method_result:update_entry#/methods/update_entry/returns"]},
"group#f07bea3bf97abdfa373c37459f49d9600135f6b48a74be86e43e07bfc8d165c3":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"structural_metadata","ip":[70,940],"pii":[500,480]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f07bea3bf97abdfa373c37459f49d9600135f6b48a74be86e43e07bfc8d165c3","st":[65,770,3],"unstructured":"unresolved","targets":["method_result:update_entry#/methods/update_entry/returns/properties/entry"]},
"group#f67efe9cfcb5ab604797037452b067da6e6796a02bb147fc8f7578d4c251c9e3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"arbitrary_content","ip":[100,900],"pii":[680,650]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f67efe9cfcb5ab604797037452b067da6e6796a02bb147fc8f7578d4c251c9e3","st":[6,970,3],"unstructured":"yes","targets":["method_result:update_entry#/methods/update_entry/returns/properties/previous_value"]}
}"####,
    }
}
// End source-owned Jev field context.
