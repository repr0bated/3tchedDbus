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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"structural_metadata","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"db6e733dc135ff4a8776aae3dcff44ba532912ee88752c634e0f6edb7bdaa06f","unstructured":"yes"} */ pub id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"application_component","ip":[30,970],"pii":[230,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"f37d3bc8246e007c81f9f9a6aa30683614b0ecc00489294c808b55fb50f06d48","unstructured":"yes"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f81c18db07f4eaee37f7bf49bcc736d434890539c7b7a29f1aa7f95691816ee9","unstructured":"no"} */ /// `None` means unbounded. Zero is rejected at creation.
    pub max_entries: Option<u64>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_a4bf287e6c75ef47a792e631_structured-v2_1846","chunk_sha256":"3f78cce19505bce4cd17867ab8f348b14477a6fa14d6ed0dfe5b755c52939975","source_sha256":"9324021d5d88aeb4ba8f52dd225321bbc64ccc52af0270f9c1b26f1be18ed8ea","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_a4bf287e6c75ef47a792e631"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":490,"context":"application_component"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"policy","source_fingerprint":"dd20d9fd004df1c8096b80bbcaa0401ceddc9435c090b1085b9cc49d9dcce608","unstructured":"no"} */ pub read_only: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"structural_metadata","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"ad26c5a5bfc25d7692169c46e0c6150429ab863803dbef28a33ac33c463e3da8","unstructured":"no"} */ pub entry_count: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"application_component","ip":[90,910],"pii":[310,690]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"ba005ec8e40c972f420f341148003daf05be1c040f3a371a367aba3c7a68e12b","unstructured":"yes"} */ pub config: JsonValue,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"structural_metadata","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"df7adcea6d0b26d5c5a6f246661b51c9d715d830246fba2a3cb9a43681888069","unstructured":"yes"} */ pub created_at: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"structural_metadata","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"f0be01a5b955922ec36a338a5a561727c1bb7d14c4a832b5dbde94dafc148d20","unstructured":"yes"} */ pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
pub struct EntryInfo {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"structural_metadata","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"5b767ba6a276690243799c777856ff371e31754919de2ba5531387f4555bc49b","unstructured":"yes"} */ pub id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"structural_metadata","ip":[20,980],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2dffc51c49d47e48ff8d1e161af56ad224d0e52ef703b4c8c69a09b1b1d632aa","unstructured":"yes"} */ pub namespace: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"structural_metadata","ip":[40,960],"pii":[270,740]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"18587b2f4d5e5c731ebe3c41623b98f24ea3b5a13699ceab0bd715ed313ea561","unstructured":"yes"} */ pub key: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_177","chunk_sha256":"736cf7a3fcb55526529cc068d418893c8f867b19068543a50984c110f5eb584b","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":910,"context":"arbitrary_content"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"content","source_fingerprint":"6ec8f297a0dedd860424580da9856e37f90c476d51f9081dd19fe51e11e91a99","unstructured":"yes"} */ pub value: JsonValue,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"structural_metadata","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"e4578920823e6a3800beb51f495b47f4121e92e9abf9e3469140d2b97f64d859","unstructured":"yes"} */ pub created_at: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"structural_metadata","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"e5c60b738c0f3e6440a49f23f0e0c4ffa5b45150b140f12a96c3b624ad1d6b6f","unstructured":"yes"} */ pub updated_at: String,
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":240,"context":"application_component","ip":[20,980],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"3543ebafad640c66f21b9a35fd87c943629ec71595f0cbc09481dabd191cf5a6","unstructured":"yes"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":280,"context":"application_component","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"f23b1e1bc8051995f58d1f48c65125f1c43b164ea032cc9af7145f628e1f55c2","unstructured":"no"} */ pub entries: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"application_component","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6586e08970050afc6f1cfc2b3b5c44c1a9d7cd3131a963167ee9842bf9ef1ec0","unstructured":"no"} */ pub max_entries: Option<u64>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"application_component","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ed63000e39717cdee6211057fadac403b843b06ba04f1c168b07eeb12e67959e","unstructured":"no"} */ pub read_only: bool,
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"c389b07aacb3c9cb4bc1703e1498a4515a975eba0d2974ae653835628e967a34","unstructured":"no"} */ /// Cozo does not report a reclaimed-byte delta.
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
"group#db6e733dc135ff4a8776aae3dcff44ba532912ee88752c634e0f6edb7bdaa06f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"structural_metadata","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"db6e733dc135ff4a8776aae3dcff44ba532912ee88752c634e0f6edb7bdaa06f","unstructured":"yes","targets":["method_result:create_namespace#/methods/create_namespace/returns/$defs/NamespaceInfo/properties/id","method_result:query_namespace#/methods/query_namespace/returns/$defs/NamespaceInfo/properties/id"]},
"group#f37d3bc8246e007c81f9f9a6aa30683614b0ecc00489294c808b55fb50f06d48":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"application_component","ip":[30,970],"pii":[230,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"f37d3bc8246e007c81f9f9a6aa30683614b0ecc00489294c808b55fb50f06d48","unstructured":"yes","targets":["method_result:create_namespace#/methods/create_namespace/returns/$defs/NamespaceInfo/properties/name","method_result:query_namespace#/methods/query_namespace/returns/$defs/NamespaceInfo/properties/name"]},
"group#f81c18db07f4eaee37f7bf49bcc736d434890539c7b7a29f1aa7f95691816ee9":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f81c18db07f4eaee37f7bf49bcc736d434890539c7b7a29f1aa7f95691816ee9","unstructured":"no","targets":["method_result:create_namespace#/methods/create_namespace/returns/$defs/NamespaceInfo/properties/max_entries","method_result:query_namespace#/methods/query_namespace/returns/$defs/NamespaceInfo/properties/max_entries"]},
"group#dd20d9fd004df1c8096b80bbcaa0401ceddc9435c090b1085b9cc49d9dcce608":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_a4bf287e6c75ef47a792e631_structured-v2_1846","chunk_sha256":"3f78cce19505bce4cd17867ab8f348b14477a6fa14d6ed0dfe5b755c52939975","source_sha256":"9324021d5d88aeb4ba8f52dd225321bbc64ccc52af0270f9c1b26f1be18ed8ea","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_a4bf287e6c75ef47a792e631"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":490,"context":"application_component"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"policy","source_fingerprint":"dd20d9fd004df1c8096b80bbcaa0401ceddc9435c090b1085b9cc49d9dcce608","unstructured":"no","targets":["method_result:create_namespace#/methods/create_namespace/returns/$defs/NamespaceInfo/properties/read_only","method_result:query_namespace#/methods/query_namespace/returns/$defs/NamespaceInfo/properties/read_only"]},
"group#ad26c5a5bfc25d7692169c46e0c6150429ab863803dbef28a33ac33c463e3da8":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"structural_metadata","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"ad26c5a5bfc25d7692169c46e0c6150429ab863803dbef28a33ac33c463e3da8","unstructured":"no","targets":["method_result:create_namespace#/methods/create_namespace/returns/$defs/NamespaceInfo/properties/entry_count","method_result:query_namespace#/methods/query_namespace/returns/$defs/NamespaceInfo/properties/entry_count"]},
"group#ba005ec8e40c972f420f341148003daf05be1c040f3a371a367aba3c7a68e12b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"application_component","ip":[90,910],"pii":[310,690]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"ba005ec8e40c972f420f341148003daf05be1c040f3a371a367aba3c7a68e12b","unstructured":"yes","targets":["method_result:create_namespace#/methods/create_namespace/returns/$defs/NamespaceInfo/properties/config","method_result:query_namespace#/methods/query_namespace/returns/$defs/NamespaceInfo/properties/config"]},
"group#df7adcea6d0b26d5c5a6f246661b51c9d715d830246fba2a3cb9a43681888069":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"structural_metadata","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"df7adcea6d0b26d5c5a6f246661b51c9d715d830246fba2a3cb9a43681888069","unstructured":"yes","targets":["method_result:create_namespace#/methods/create_namespace/returns/$defs/NamespaceInfo/properties/created_at","method_result:query_namespace#/methods/query_namespace/returns/$defs/NamespaceInfo/properties/created_at"]},
"group#f0be01a5b955922ec36a338a5a561727c1bb7d14c4a832b5dbde94dafc148d20":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"structural_metadata","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"f0be01a5b955922ec36a338a5a561727c1bb7d14c4a832b5dbde94dafc148d20","unstructured":"yes","targets":["method_result:create_namespace#/methods/create_namespace/returns/$defs/NamespaceInfo/properties/updated_at","method_result:query_namespace#/methods/query_namespace/returns/$defs/NamespaceInfo/properties/updated_at"]},
"group#5b767ba6a276690243799c777856ff371e31754919de2ba5531387f4555bc49b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"structural_metadata","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"5b767ba6a276690243799c777856ff371e31754919de2ba5531387f4555bc49b","unstructured":"yes","targets":["method_result:get_entry#/methods/get_entry/returns/$defs/EntryInfo/properties/id","method_result:insert_entry#/methods/insert_entry/returns/$defs/EntryInfo/properties/id","method_result:update_entry#/methods/update_entry/returns/$defs/EntryInfo/properties/id"]},
"group#2dffc51c49d47e48ff8d1e161af56ad224d0e52ef703b4c8c69a09b1b1d632aa":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"structural_metadata","ip":[20,980],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2dffc51c49d47e48ff8d1e161af56ad224d0e52ef703b4c8c69a09b1b1d632aa","unstructured":"yes","targets":["method_result:get_entry#/methods/get_entry/returns/$defs/EntryInfo/properties/namespace","method_result:insert_entry#/methods/insert_entry/returns/$defs/EntryInfo/properties/namespace","method_result:update_entry#/methods/update_entry/returns/$defs/EntryInfo/properties/namespace"]},
"group#18587b2f4d5e5c731ebe3c41623b98f24ea3b5a13699ceab0bd715ed313ea561":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"structural_metadata","ip":[40,960],"pii":[270,740]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"18587b2f4d5e5c731ebe3c41623b98f24ea3b5a13699ceab0bd715ed313ea561","unstructured":"yes","targets":["method_result:get_entry#/methods/get_entry/returns/$defs/EntryInfo/properties/key","method_result:insert_entry#/methods/insert_entry/returns/$defs/EntryInfo/properties/key","method_result:update_entry#/methods/update_entry/returns/$defs/EntryInfo/properties/key"]},
"group#6ec8f297a0dedd860424580da9856e37f90c476d51f9081dd19fe51e11e91a99":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_177","chunk_sha256":"736cf7a3fcb55526529cc068d418893c8f867b19068543a50984c110f5eb584b","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":910,"context":"arbitrary_content"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"content","source_fingerprint":"6ec8f297a0dedd860424580da9856e37f90c476d51f9081dd19fe51e11e91a99","unstructured":"yes","targets":["method_result:get_entry#/methods/get_entry/returns/$defs/EntryInfo/properties/value","method_result:insert_entry#/methods/insert_entry/returns/$defs/EntryInfo/properties/value","method_result:update_entry#/methods/update_entry/returns/$defs/EntryInfo/properties/value"]},
"group#e4578920823e6a3800beb51f495b47f4121e92e9abf9e3469140d2b97f64d859":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"structural_metadata","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"e4578920823e6a3800beb51f495b47f4121e92e9abf9e3469140d2b97f64d859","unstructured":"yes","targets":["method_result:get_entry#/methods/get_entry/returns/$defs/EntryInfo/properties/created_at","method_result:insert_entry#/methods/insert_entry/returns/$defs/EntryInfo/properties/created_at","method_result:update_entry#/methods/update_entry/returns/$defs/EntryInfo/properties/created_at"]},
"group#e5c60b738c0f3e6440a49f23f0e0c4ffa5b45150b140f12a96c3b624ad1d6b6f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"structural_metadata","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"e5c60b738c0f3e6440a49f23f0e0c4ffa5b45150b140f12a96c3b624ad1d6b6f","unstructured":"yes","targets":["method_result:get_entry#/methods/get_entry/returns/$defs/EntryInfo/properties/updated_at","method_result:insert_entry#/methods/insert_entry/returns/$defs/EntryInfo/properties/updated_at","method_result:update_entry#/methods/update_entry/returns/$defs/EntryInfo/properties/updated_at"]},
"group#3543ebafad640c66f21b9a35fd87c943629ec71595f0cbc09481dabd191cf5a6":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":240,"context":"application_component","ip":[20,980],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"3543ebafad640c66f21b9a35fd87c943629ec71595f0cbc09481dabd191cf5a6","unstructured":"yes","targets":["method_result:get_stats#/methods/get_stats/returns/$defs/NamespaceStats/properties/name"]},
"group#f23b1e1bc8051995f58d1f48c65125f1c43b164ea032cc9af7145f628e1f55c2":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":280,"context":"application_component","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"f23b1e1bc8051995f58d1f48c65125f1c43b164ea032cc9af7145f628e1f55c2","unstructured":"no","targets":["method_result:get_stats#/methods/get_stats/returns/$defs/NamespaceStats/properties/entries"]},
"group#6586e08970050afc6f1cfc2b3b5c44c1a9d7cd3131a963167ee9842bf9ef1ec0":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"application_component","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6586e08970050afc6f1cfc2b3b5c44c1a9d7cd3131a963167ee9842bf9ef1ec0","unstructured":"no","targets":["method_result:get_stats#/methods/get_stats/returns/$defs/NamespaceStats/properties/max_entries"]},
"group#ed63000e39717cdee6211057fadac403b843b06ba04f1c168b07eeb12e67959e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"application_component","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ed63000e39717cdee6211057fadac403b843b06ba04f1c168b07eeb12e67959e","unstructured":"no","targets":["method_result:get_stats#/methods/get_stats/returns/$defs/NamespaceStats/properties/read_only"]},
"group#c389b07aacb3c9cb4bc1703e1498a4515a975eba0d2974ae653835628e967a34":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"c389b07aacb3c9cb4bc1703e1498a4515a975eba0d2974ae653835628e967a34","unstructured":"no","targets":["method_result:compact#/methods/compact/returns/properties/reclaimed_bytes"]},
"group#6d87b9710844758adf13f52985a925d057726206e1a952a903a46f7186be9f43":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"application_component","ip":[20,980],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"6d87b9710844758adf13f52985a925d057726206e1a952a903a46f7186be9f43","unstructured":"yes","targets":["state#/fields/backend"]},
"group#5ec5ce6dd4ccee61d6ef31978281be9d7ccf0b9e54794dc7275d7b88c5ff4dd0":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"identity_access","ip":[20,980],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"5ec5ce6dd4ccee61d6ef31978281be9d7ccf0b9e54794dc7275d7b88c5ff4dd0","unstructured":"yes","targets":["state#/fields/isolation"]},
"group#c65fc72919d0329757dad57c77161b2d5a84066996708c87f62631fd2f0ca221":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"code_schema","ip":[20,980],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c65fc72919d0329757dad57c77161b2d5a84066996708c87f62631fd2f0ca221","unstructured":"unresolved","targets":["method_input:clear_namespace#/methods/clear_namespace/args"]},
"group#72a21be3f6c5519970d69e543790ff0cfd89d2f611109c3fb1366334fe35db15":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"code_schema","ip":[20,980],"pii":[170,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"72a21be3f6c5519970d69e543790ff0cfd89d2f611109c3fb1366334fe35db15","unstructured":"no","targets":["method_input:clear_namespace#/methods/clear_namespace/args/additionalProperties"]},
"group#7e41131f16fd97e0a185d945f0d5242a1d95e1e710fa63c207be63eabb0aa66a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":220,"context":"application_component","ip":[30,980],"pii":[270,740]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7e41131f16fd97e0a185d945f0d5242a1d95e1e710fa63c207be63eabb0aa66a","unstructured":"yes","targets":["method_input:clear_namespace#/methods/clear_namespace/args/properties/name"]},
"group#d5cfe000cc85d8c582fdca005e02cd43b7ad859587c5cea7260451129d83aecb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"code_schema","ip":[20,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d5cfe000cc85d8c582fdca005e02cd43b7ad859587c5cea7260451129d83aecb","unstructured":"yes","targets":["method_result:clear_namespace#/methods/clear_namespace/returns"]},
"group#cca50ce7a9d3a2a6a52e825bd1cf2422b2dc9b775a9ecef8a61fe9f05464f3e0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":280,"context":"workflow_operation","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cca50ce7a9d3a2a6a52e825bd1cf2422b2dc9b775a9ecef8a61fe9f05464f3e0","unstructured":"no","targets":["method_result:clear_namespace#/methods/clear_namespace/returns/properties/deleted_entries"]},
"group#fa55f0d1e118346841de716218ab6a6133a27167fd9e9b5865546ae761531334":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"structural_metadata","ip":[20,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"fa55f0d1e118346841de716218ab6a6133a27167fd9e9b5865546ae761531334","unstructured":"yes","targets":["method_input:compact#/methods/compact/args"]},
"group#eb7c2169247a2aae3cf7f45c05a7e9086ff356ee9f97e52fba34ffbdfbff9f4e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"structural_metadata","ip":[20,980],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"eb7c2169247a2aae3cf7f45c05a7e9086ff356ee9f97e52fba34ffbdfbff9f4e","unstructured":"yes","targets":["method_result:compact#/methods/compact/returns"]},
"group#eb4a86fc0bbc5358d7463358cc2a989ac77aa8ce7207fb23887dc37e94985bc7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":260,"context":"infrastructure","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"eb4a86fc0bbc5358d7463358cc2a989ac77aa8ce7207fb23887dc37e94985bc7","unstructured":"yes","targets":["method_result:compact#/methods/compact/returns/properties/compacted_at"]},
"group#eb1b8799a48180e1976c7373f4cae6c1cab564a1c71503bc0953b428bea2db28":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":210,"context":"infrastructure","ip":[20,980],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"eb1b8799a48180e1976c7373f4cae6c1cab564a1c71503bc0953b428bea2db28","unstructured":"yes","targets":["method_result:compact#/methods/compact/returns/properties/scope"]},
"group#2d0aa84428a9456ef2bec7da5967d30521b2d72edfd589060671c09c56c4cfd6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":220,"context":"code_schema","ip":[70,930],"pii":[260,740]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2d0aa84428a9456ef2bec7da5967d30521b2d72edfd589060671c09c56c4cfd6","unstructured":"yes","targets":["method_input:create_namespace#/methods/create_namespace/args"]},
"group#098caf87b168e744ef1d7841cee395f2ee3f39995b834d26e27af986c4b4176b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"code_schema","ip":[30,980],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"098caf87b168e744ef1d7841cee395f2ee3f39995b834d26e27af986c4b4176b","unstructured":"no","targets":["method_input:create_namespace#/methods/create_namespace/args/additionalProperties"]},
"group#645ec1f43fe21f19238d2ba339eb1df59f414af656eec7e5146d579775bd2adf":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"application_component","ip":[70,930],"pii":[190,810]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"645ec1f43fe21f19238d2ba339eb1df59f414af656eec7e5146d579775bd2adf","unstructured":"yes","targets":["method_input:create_namespace#/methods/create_namespace/args/properties/config"]},
"group#627b8bc2036964a13743f91c72381dd0794bee5dde5b7f5b636ad05dc6893f18":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"627b8bc2036964a13743f91c72381dd0794bee5dde5b7f5b636ad05dc6893f18","unstructured":"no","targets":["method_input:create_namespace#/methods/create_namespace/args/properties/max_entries"]},
"group#2d9265b45348bb1cde7368d56a10f6d78416ff61da65d019c766efe233fe443d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"application_component","ip":[60,950],"pii":[250,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2d9265b45348bb1cde7368d56a10f6d78416ff61da65d019c766efe233fe443d","unstructured":"yes","targets":["method_input:create_namespace#/methods/create_namespace/args/properties/name"]},
"group#3fc5f1182486c243dae9c7d1b83256d564b05d7af9e3b2fb598d8d461feeafa6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3fc5f1182486c243dae9c7d1b83256d564b05d7af9e3b2fb598d8d461feeafa6","unstructured":"no","targets":["method_input:create_namespace#/methods/create_namespace/args/properties/read_only"]},
"group#cccc3cc05c14ec442fdf1ad42f828ab25f0361a3f3dfad06174a8aaaa05d7294":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"code_schema","ip":[40,970],"pii":[230,770]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"cccc3cc05c14ec442fdf1ad42f828ab25f0361a3f3dfad06174a8aaaa05d7294","unstructured":"yes","targets":["method_result:create_namespace#/methods/create_namespace/returns"]},
"group#6186cbd48e9b6762888ea1e96aa1a32fce41d12a10134abf89bb10a53cf90c2f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"code_schema","ip":[30,980],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6186cbd48e9b6762888ea1e96aa1a32fce41d12a10134abf89bb10a53cf90c2f","unstructured":"yes","targets":["method_result:create_namespace#/methods/create_namespace/returns/$defs/NamespaceInfo","method_result:query_namespace#/methods/query_namespace/returns/$defs/NamespaceInfo"]},
"group#4afe6faf1700395e2b3816a1f8c35473a6fd010f1d8c41303b30c401c2a42b36":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":280,"context":"workflow_operation","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"4afe6faf1700395e2b3816a1f8c35473a6fd010f1d8c41303b30c401c2a42b36","unstructured":"no","targets":["method_result:create_namespace#/methods/create_namespace/returns/properties/created"]},
"group#bc2bce15df7918ffc6f96b42db1772175f5dd481c67b3c47fbb05f4a5985cb88":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"application_component","ip":[50,960],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bc2bce15df7918ffc6f96b42db1772175f5dd481c67b3c47fbb05f4a5985cb88","unstructured":"unresolved","targets":["method_result:create_namespace#/methods/create_namespace/returns/properties/namespace"]},
"group#abfb939247b8bed09f714396e2644e4ce9985d7c9cc74dfea0ccabc85ad19f14":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"code_schema","ip":[40,960],"pii":[360,630]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"abfb939247b8bed09f714396e2644e4ce9985d7c9cc74dfea0ccabc85ad19f14","unstructured":"unresolved","targets":["method_input:delete_entry#/methods/delete_entry/args"]},
"group#f3896bb25b1421534eda68ee2e7b61cc0adeb46570796e55c93ec0da7eb6962e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"code_schema","ip":[10,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f3896bb25b1421534eda68ee2e7b61cc0adeb46570796e55c93ec0da7eb6962e","unstructured":"no","targets":["method_input:delete_entry#/methods/delete_entry/args/additionalProperties"]},
"group#c2bb4d6b4eda5248f2df94976f66b6e8a1600a403346d6a959939e64141fd142":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"structural_metadata","ip":[40,970],"pii":[280,730]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c2bb4d6b4eda5248f2df94976f66b6e8a1600a403346d6a959939e64141fd142","unstructured":"yes","targets":["method_input:delete_entry#/methods/delete_entry/args/properties/key"]},
"group#74eea971efa649f8053565afd756f016b3f6b002aa2118a58a6d4e7f90480226":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"structural_metadata","ip":[30,980],"pii":[170,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"74eea971efa649f8053565afd756f016b3f6b002aa2118a58a6d4e7f90480226","unstructured":"yes","targets":["method_input:delete_entry#/methods/delete_entry/args/properties/namespace"]},
"group#4ea9f9fca9ed11abfbf83f8a1aa031c14d718199a872e4c00db34c2437cae7b6":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"structural_metadata","ip":[40,970],"pii":[240,770]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4ea9f9fca9ed11abfbf83f8a1aa031c14d718199a872e4c00db34c2437cae7b6","unstructured":"yes","targets":["method_result:delete_entry#/methods/delete_entry/returns"]},
"group#30bd9c71b336087174950c3217cd7bd66f8753c223d89229640ff3e19fd5cefa":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"structural_metadata","ip":[10,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"30bd9c71b336087174950c3217cd7bd66f8753c223d89229640ff3e19fd5cefa","unstructured":"yes","targets":["method_result:delete_entry#/methods/delete_entry/returns/properties/deleted_entry_id"]},
"group#d99f4a799c55240adbc5e63c12f76bb656150f6f7460122ba75c88852bf817f6":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"code_schema","ip":[20,980],"pii":[240,770]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d99f4a799c55240adbc5e63c12f76bb656150f6f7460122ba75c88852bf817f6","unstructured":"yes","targets":["method_input:delete_namespace#/methods/delete_namespace/args"]},
"group#865e95667a9631863fce61d89369423936e50e01a82a26f7610cab65d284c59a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"code_schema","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"865e95667a9631863fce61d89369423936e50e01a82a26f7610cab65d284c59a","unstructured":"no","targets":["method_input:delete_namespace#/methods/delete_namespace/args/additionalProperties"]},
"group#45ad119fd301325613f07e864a5f2d729c9be864b4df5dd999b3670843b62889":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"code_schema","ip":[30,970],"pii":[250,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"45ad119fd301325613f07e864a5f2d729c9be864b4df5dd999b3670843b62889","unstructured":"yes","targets":["method_input:delete_namespace#/methods/delete_namespace/args/properties/name"]},
"group#0e02839c26b2caa4938440c2028f99d3ec120e03c357827e5d43a903fa106256":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"code_schema","ip":[30,970],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0e02839c26b2caa4938440c2028f99d3ec120e03c357827e5d43a903fa106256","unstructured":"unresolved","targets":["method_result:delete_namespace#/methods/delete_namespace/returns"]},
"group#9371eeade85cc7fb36f05f5569bbcbb80c99ef8414483c1d2d7b8b36a3e2a82f":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"workflow_operation","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"9371eeade85cc7fb36f05f5569bbcbb80c99ef8414483c1d2d7b8b36a3e2a82f","unstructured":"no","targets":["method_result:delete_namespace#/methods/delete_namespace/returns/properties/deleted"]},
"group#da05351198356b4cadbb0af9911f9ca1235f48c1edc43432f987751869dd349c":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"structural_metadata","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"da05351198356b4cadbb0af9911f9ca1235f48c1edc43432f987751869dd349c","unstructured":"no","targets":["method_result:delete_namespace#/methods/delete_namespace/returns/properties/deleted_entries"]},
"group#029dcdcbc2b52d2922649de5538c567b14323067ff635154f5c201a42bd7131c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"code_schema","ip":[30,980],"pii":[220,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"029dcdcbc2b52d2922649de5538c567b14323067ff635154f5c201a42bd7131c","unstructured":"unresolved","targets":["method_input:get_entry#/methods/get_entry/args"]},
"group#d93087b5d3c9cfedfcd77f25fe3c165b4583e89e0adf1bff2d0ed4a9a963fc0d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"code_schema","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d93087b5d3c9cfedfcd77f25fe3c165b4583e89e0adf1bff2d0ed4a9a963fc0d","unstructured":"no","targets":["method_input:get_entry#/methods/get_entry/args/additionalProperties"]},
"group#0282b7080246c9ae39e2f965e78f5038624adb2624fcbf6d6508506f409da2e1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[40,960],"pii":[320,690]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"0282b7080246c9ae39e2f965e78f5038624adb2624fcbf6d6508506f409da2e1","unstructured":"yes","targets":["method_input:get_entry#/methods/get_entry/args/properties/key"]},
"group#17d6a0fb8dfd44fa1091a24c6664f25d56b6870f61ec60a84fa8814b4d16e258":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"structural_metadata","ip":[30,970],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"17d6a0fb8dfd44fa1091a24c6664f25d56b6870f61ec60a84fa8814b4d16e258","unstructured":"yes","targets":["method_input:get_entry#/methods/get_entry/args/properties/namespace"]},
"group#9045a9b7c579ff600d09f9aaf95077995ed9fecd013ffd576834ba73dec6585c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"code_schema","ip":[50,950],"pii":[530,460]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9045a9b7c579ff600d09f9aaf95077995ed9fecd013ffd576834ba73dec6585c","unstructured":"yes","targets":["method_result:get_entry#/methods/get_entry/returns"]},
"group#56924fe449bb48a91972c17c139df23aa78c203b8c1f069cbc7c12479ad37108":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"code_schema","ip":[40,960],"pii":[360,660]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"56924fe449bb48a91972c17c139df23aa78c203b8c1f069cbc7c12479ad37108","unstructured":"yes","targets":["method_result:get_entry#/methods/get_entry/returns/$defs/EntryInfo","method_result:insert_entry#/methods/insert_entry/returns/$defs/EntryInfo","method_result:update_entry#/methods/update_entry/returns/$defs/EntryInfo"]},
"group#e9320855d3c56458a3f66e125ace74d6f58119511feb680cf005a367f89e6b69":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"code_schema","ip":[70,930],"pii":[490,520]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e9320855d3c56458a3f66e125ace74d6f58119511feb680cf005a367f89e6b69","unstructured":"yes","targets":["method_result:get_entry#/methods/get_entry/returns/properties/entry"]},
"group#4c0d1d8ca40f71694a1adf60cb4d957be8946ae862e20cb9e70507fa4557a2bf":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"code_schema","ip":[40,960],"pii":[360,650]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4c0d1d8ca40f71694a1adf60cb4d957be8946ae862e20cb9e70507fa4557a2bf","unstructured":"yes","targets":["method_result:get_entry#/methods/get_entry/returns/properties/entry/anyOf/0"]},
"group#ce15efac2130fa2864de6f98b09978097ec586d29ca13d44f38b7fb4e3c93af7":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"code_schema","ip":[20,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ce15efac2130fa2864de6f98b09978097ec586d29ca13d44f38b7fb4e3c93af7","unstructured":"no","targets":["method_result:get_entry#/methods/get_entry/returns/properties/entry/anyOf/1"]},
"group#7af9849d5c614dc478b5bbb877bdf4fc12c7ca2696566e0993797bcf5ae3c3bb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"code_schema","ip":[10,990],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7af9849d5c614dc478b5bbb877bdf4fc12c7ca2696566e0993797bcf5ae3c3bb","unstructured":"yes","targets":["method_input:get_stats#/methods/get_stats/args"]},
"group#7ac7b309ed1072adad11c49e3903732f4eeda94bd17f301bf52cd64a9901bcdf":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"code_schema","ip":[40,970],"pii":[290,710]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7ac7b309ed1072adad11c49e3903732f4eeda94bd17f301bf52cd64a9901bcdf","unstructured":"yes","targets":["method_result:get_stats#/methods/get_stats/returns"]},
"group#aa6eb04637e9b1642930d945b50c48957bc97bff8cc7a498ffede7fc902bdacd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"code_schema","ip":[20,980],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"aa6eb04637e9b1642930d945b50c48957bc97bff8cc7a498ffede7fc902bdacd","unstructured":"unresolved","targets":["method_result:get_stats#/methods/get_stats/returns/$defs/NamespaceStats"]},
"group#c51ee3ce867341061836024f265f9be38776a32895edf6af0f3001d2e98fe6e3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"structural_metadata","ip":[20,980],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c51ee3ce867341061836024f265f9be38776a32895edf6af0f3001d2e98fe6e3","unstructured":"yes","targets":["method_result:get_stats#/methods/get_stats/returns/properties/namespaces"]},
"group#63d3ac0b7ccffd0fe0dc9b97fc8bf769a1e4f7e37626438f57427d1af1fd1ccf":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"structural_metadata","ip":[30,980],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"63d3ac0b7ccffd0fe0dc9b97fc8bf769a1e4f7e37626438f57427d1af1fd1ccf","unstructured":"unresolved","targets":["method_result:get_stats#/methods/get_stats/returns/properties/namespaces/items"]},
"group#14e4e194691225a805be76ef0f520272254fa6e20efc3039deca46c21f0e547c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"structural_metadata","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"14e4e194691225a805be76ef0f520272254fa6e20efc3039deca46c21f0e547c","unstructured":"no","targets":["method_result:get_stats#/methods/get_stats/returns/properties/total_entries"]},
"group#b6f953cdc3bda05b2af8d965f58db2922d167b2830d95d1ce602a0b8c930e921":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"structural_metadata","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"b6f953cdc3bda05b2af8d965f58db2922d167b2830d95d1ce602a0b8c930e921","unstructured":"no","targets":["method_result:get_stats#/methods/get_stats/returns/properties/total_namespaces"]},
"group#2e80de448cc93481ea1cbdbf49700f44f64bed5da19e6007eae207d340b7d3d5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"code_schema","ip":[50,960],"pii":[490,520]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2e80de448cc93481ea1cbdbf49700f44f64bed5da19e6007eae207d340b7d3d5","unstructured":"yes","targets":["method_input:insert_entry#/methods/insert_entry/args"]},
"group#e3a6ef4dce100a25b0f09a6079b61a30675bfa987093c54a703ef647af3ec7ce":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"code_schema","ip":[50,950],"pii":[210,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e3a6ef4dce100a25b0f09a6079b61a30675bfa987093c54a703ef647af3ec7ce","unstructured":"no","targets":["method_input:insert_entry#/methods/insert_entry/args/additionalProperties"]},
"group#f3d2c74919e6c8d35fbb8cc2694fc22b41c40d3b62d1558baa881365a89a66bd":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"structural_metadata","ip":[40,960],"pii":[370,640]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"f3d2c74919e6c8d35fbb8cc2694fc22b41c40d3b62d1558baa881365a89a66bd","unstructured":"yes","targets":["method_input:insert_entry#/methods/insert_entry/args/properties/key"]},
"group#21cf2d9b90470e525d561f63e6ea5600b82fc47998d57c19cd3be3460cf621bc":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"structural_metadata","ip":[20,980],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"21cf2d9b90470e525d561f63e6ea5600b82fc47998d57c19cd3be3460cf621bc","unstructured":"yes","targets":["method_input:insert_entry#/methods/insert_entry/args/properties/namespace"]},
"group#ce25df92da4b89bba4f5c0ad49db985c66e2fc60eb5d37fd3f4d82e7b2d762c1":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_325","chunk_sha256":"736cf7a3fcb55526529cc068d418893c8f867b19068543a50984c110f5eb584b","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":890,"context":"arbitrary_content"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"content","source_fingerprint":"ce25df92da4b89bba4f5c0ad49db985c66e2fc60eb5d37fd3f4d82e7b2d762c1","unstructured":"yes","targets":["method_input:insert_entry#/methods/insert_entry/args/properties/value"]},
"group#bc38da4a26e2b520b8534465cb810c7caa55cee5ea4fd3a4765e4d0a82e56c6f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"code_schema","ip":[50,950],"pii":[350,670]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"bc38da4a26e2b520b8534465cb810c7caa55cee5ea4fd3a4765e4d0a82e56c6f","unstructured":"yes","targets":["method_result:insert_entry#/methods/insert_entry/returns"]},
"group#9c14666dc05e5f8fff76457b2310a4c5dd7cd6752db1c4e108df2b1a2b6edd36":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"code_schema","ip":[70,940],"pii":[380,620]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9c14666dc05e5f8fff76457b2310a4c5dd7cd6752db1c4e108df2b1a2b6edd36","unstructured":"yes","targets":["method_result:insert_entry#/methods/insert_entry/returns/properties/entry"]},
"group#363da79b9be623d8fa2927b6d5b4980f07954a922a0574aa6cfcc30ce03ff721":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"structural_metadata","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"363da79b9be623d8fa2927b6d5b4980f07954a922a0574aa6cfcc30ce03ff721","unstructured":"no","targets":["method_result:insert_entry#/methods/insert_entry/returns/properties/entry_count"]},
"group#d95f2c536173cfe7cbdf9da1d02be12c165afbc13df3db5483bf61746861a22a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"code_schema","ip":[50,950],"pii":[180,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d95f2c536173cfe7cbdf9da1d02be12c165afbc13df3db5483bf61746861a22a","unstructured":"unresolved","targets":["method_input:query_namespace#/methods/query_namespace/args"]},
"group#bb5ae3e35f8ca756564995b0065d18a1f1b69e8c14a2f525f0fdd9783cfb5723":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"code_schema","ip":[30,980],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bb5ae3e35f8ca756564995b0065d18a1f1b69e8c14a2f525f0fdd9783cfb5723","unstructured":"no","targets":["method_input:query_namespace#/methods/query_namespace/args/additionalProperties"]},
"group#13b4841ceed15ff36695b83c103298041bc73f0e46ebd14f9909f2d15942f098":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_174","chunk_sha256":"1299269ea94776efcdfb12941fbc444a687e582262e03760569ec1d192d19217","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"13b4841ceed15ff36695b83c103298041bc73f0e46ebd14f9909f2d15942f098","unstructured":"yes","targets":["method_input:query_namespace#/methods/query_namespace/args/properties/name"]},
"group#05b902e65ea2b39305c9ef47039fb027b69875b8ae87048e403e2e262c85a6cd":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_6378b427118371a868aa82ee_structured-v3_0","chunk_sha256":"a2846f8f3a6953482076169aa1d650a1567d03388304618144967eb923a46afd","source_sha256":"fdfbb6847f26abe30548c5fe29529444807c17c5749a231c30b3304f4ed45b01","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-to-policy/3b29242c6313395278dc521426e5ed301a3a12c8/go/docs/ocm/final-outputs/assessment-results.json","version_id":"ver_6378b427118371a868aa82ee"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"05b902e65ea2b39305c9ef47039fb027b69875b8ae87048e403e2e262c85a6cd","unstructured":"yes","targets":["method_result:query_namespace#/methods/query_namespace/returns"]},
"group#0a4208e6a8b5703f972250a08a085410e2f78b76f1a0698d0f66a79f5f6e5f2e":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_240","chunk_sha256":"06e47a4e3d31b0405f7d45625bbfb15348b1c269ea9fbdb182abe12667437111","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":440,"context":"code_schema"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"0a4208e6a8b5703f972250a08a085410e2f78b76f1a0698d0f66a79f5f6e5f2e","unstructured":"unresolved","targets":["method_result:query_namespace#/methods/query_namespace/returns/properties/namespace"]},
"group#7215dedfe0775dd7c1faf568490c64f5930f95533f5a8270d65981fdc37e59cb":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"code_schema","ip":[30,980],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7215dedfe0775dd7c1faf568490c64f5930f95533f5a8270d65981fdc37e59cb","unstructured":"unresolved","targets":["method_result:query_namespace#/methods/query_namespace/returns/properties/namespace/anyOf/0"]},
"group#cfa42c88a5e3417e8185fcac36921514f692690b9cb48df34989771cd671e7a8":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"code_schema","ip":[20,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cfa42c88a5e3417e8185fcac36921514f692690b9cb48df34989771cd671e7a8","unstructured":"no","targets":["method_result:query_namespace#/methods/query_namespace/returns/properties/namespace/anyOf/1"]},
"group#6dc1e8f1dab9b4db28b249fdeaee7bd44816d72473bd42717d3ff813650aefa3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"code_schema","ip":[100,900],"pii":[610,580]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6dc1e8f1dab9b4db28b249fdeaee7bd44816d72473bd42717d3ff813650aefa3","unstructured":"yes","targets":["method_input:update_entry#/methods/update_entry/args"]},
"group#ee42f8692423e5321ce208cf81cd66eaf0bdeee36b3f94086e64a296327ea492":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"code_schema","ip":[30,970],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ee42f8692423e5321ce208cf81cd66eaf0bdeee36b3f94086e64a296327ea492","unstructured":"no","targets":["method_input:update_entry#/methods/update_entry/args/additionalProperties"]},
"group#26ebb2491d2a72b979694f5e20c1dde2525fbcf985de4acde39b565ea7b2e686":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"structural_metadata","ip":[50,960],"pii":[320,690]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"26ebb2491d2a72b979694f5e20c1dde2525fbcf985de4acde39b565ea7b2e686","unstructured":"yes","targets":["method_input:update_entry#/methods/update_entry/args/properties/key"]},
"group#e19b73ca6bf3e4ad11f47f37644bb9cca7c468184e15a50c83b6611671aa625a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"structural_metadata","ip":[30,970],"pii":[170,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e19b73ca6bf3e4ad11f47f37644bb9cca7c468184e15a50c83b6611671aa625a","unstructured":"yes","targets":["method_input:update_entry#/methods/update_entry/args/properties/namespace"]},
"group#5cc53767d7d42e01b27fd7e90a67b008e789f1b20eaa59283b133f19af31fe61":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"arbitrary_content","ip":[140,860],"pii":[720,690]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"5cc53767d7d42e01b27fd7e90a67b008e789f1b20eaa59283b133f19af31fe61","unstructured":"yes","targets":["method_input:update_entry#/methods/update_entry/args/properties/value"]},
"group#4ec78b54e6d5cfef4e0e9aab0624893a8fbef5481b4447c709cbfab35878455e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"structural_metadata","ip":[30,970],"pii":[570,500]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4ec78b54e6d5cfef4e0e9aab0624893a8fbef5481b4447c709cbfab35878455e","unstructured":"yes","targets":["method_result:update_entry#/methods/update_entry/returns"]},
"group#e3c5d0cf4075e03e3357acb08d0ba3341ed02baf46dd639ad5ac7d6dc9d384f7":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"structural_metadata","ip":[70,940],"pii":[500,480]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e3c5d0cf4075e03e3357acb08d0ba3341ed02baf46dd639ad5ac7d6dc9d384f7","unstructured":"unresolved","targets":["method_result:update_entry#/methods/update_entry/returns/properties/entry"]},
"group#7f33ae5ff7f2dd1f5bd7e666ee22e56da010316d50df6bff6eed4b77bab11b98":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"arbitrary_content","ip":[100,900],"pii":[680,650]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7f33ae5ff7f2dd1f5bd7e666ee22e56da010316d50df6bff6eed4b77bab11b98","unstructured":"yes","targets":["method_result:update_entry#/methods/update_entry/returns/properties/previous_value"]}
}"####,
    }
}
// End source-owned Jev field context.
