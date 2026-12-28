//! `datastore` indexes the canonical committed public plugin projections.
//!
//! The five retained methods are read-only views over manifest-pinned sealed
//! schemas and the matching SHM projection generation. This plugin owns the
//! method contract; it does not create a database, read private runtime
//! documents, or aggregate independently owned audit/execution stores.

use anyhow::{Result, bail};
use async_trait::async_trait;
use op_state::{ApplyResult, Checkpoint, PluginCapabilities, StateDiff, StatePlugin};
use op_state_store::PluginSchema;
use serde::{Deserialize, Serialize};
use simd_json::OwnedValue as Value;

pub const MAX_DATASTORE_SELECTION: usize = 256;
pub const MAX_DATASTORE_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.software.plugin.datastore.schema@v2"))]
#[schemars(extend("x-oscal-category" = "data"))]
pub struct DataStoreState {
    pub generation: u64,
    pub catalog_hash: String,
    pub object_count: usize,
    pub present_count: usize,
    pub withheld_count: usize,
    pub unobserved_count: usize,
    pub state_bytes: u64,
    pub objects: Vec<DataStoreObjectRef>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PublicObjectExposure {
    /// A committed observation exists and was filtered by the sealed schema's
    /// explicit public-state policy.
    Present,
    /// The sealed schema deliberately declares no public-state paths.
    Withheld,
    /// The schema exposes public paths, but no observation has been committed.
    Unobserved,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct DataStoreObjectRef {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"structural_metadata","ip":[20,980],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2c2093fd68a1357f303c137901619c155ed9416daa04335ff205a00afbb42923","st":[57,870,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub plugin_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"structural_metadata","ip":[40,960],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"bf41cdab0bcd7650a9e9ad74cac2522bd8ddc23f29ae525cc1b0c8e4f6bbb92a","st":[57,590,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub object_path: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"structural_metadata","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"28fa541f29ec2e45645080ca7f3c4175bf343ec7d00af46151418bdfe45107dc","st":[26,1000,3],"unstructured":"yes","semantic_type_hint":"hash_digest"} */ pub schema_hash: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"structural_metadata","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9d58edb9551b6b549fed9597b0e787d189fbafede6338c37a8ddc221be6f97f0","st":[65,740,3],"unstructured":"unresolved","semantic_type_hint":"structured_record"} */ pub exposure: PublicObjectExposure,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"structural_metadata","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"9ea4a356faba3e6c5ac3ecca3401747fd7ba07cf2aecbba40035313e09e49a08","st":[62,990,3],"unstructured":"no","semantic_type_hint":"size"} */ pub state_bytes: u64,
}

/// Schema-owned dynamic content inside a typed, generation-bound envelope.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct DataStoreObject {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"structural_metadata","ip":[20,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"0a50e8f19278aac0ea822cd8585884efb60d43e1c7f226a0cd86befbe50355ab","st":[65,860,3],"unstructured":"unresolved","semantic_type_hint":"structured_record"} */ pub reference: DataStoreObjectRef,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_2cce6fbde62d2997efd282ad_structured-v3_6","chunk_sha256":"0dcbb4154ea89794a22ce4a67582fb873922a3fcfa92d04a37fb97e8a43aa4a0","source_sha256":"4f9e277a177adbcca9527612ce450a33dc6096773fa229d413d801d196c61985","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_assessment-results_schema.json","version_id":"ver_2cce6fbde62d2997efd282ad"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":990,"context":"code_schema"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"c6132b7f5c4e77e7e664f210624c9662eb1b88ce5f9c2a782f07107c31f97b6f","st":[65,590,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Structurally exact JSON parsed from the manifest-pinned sealed plugin
    /// schema. `reference.schema_hash` binds it to the original sealed bytes.
    pub schema: serde_json::Value,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"arbitrary_content","ip":[170,830],"pii":[570,560]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"e1b5877b99d7b3672536721b68b0bd0f372012a66c78cb658fd8b799306e1c2f","st":[6,850,3],"unstructured":"yes","semantic_type_hint":"content_payload"} */ /// Policy-filtered committed state. `None` is explained by `exposure`.
    pub state: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SnapshotBinding {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"structural_metadata","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"282a7f7ed0ec8666f3f785c591a40632dd348f53fafdf0815cfb8d10f6e84c56","st":[30,500,3],"unstructured":"no","semantic_type_hint":"unknown"} */ pub generation: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"structural_metadata","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"65cd39688fdb8d7cfb11de3a0e533a8a2eda0cad528ffa548c47d266376dee89","st":[26,980,3],"unstructured":"yes","semantic_type_hint":"hash_digest"} */ pub catalog_hash: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PluginSelection {
    /// Exact sealed plugin ids. Empty selects the whole sealed catalog.
    #[serde(default)]
    #[schemars(length(max = 256), inner(length(min = 1, max = 128)))]
    pub plugin_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetObjectInput {
    #[schemars(length(min = 1, max = 128))]
    pub plugin_id: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct QueryInput {
    /// Exact sealed plugin ids. Empty selects the whole sealed catalog.
    #[serde(default)]
    #[schemars(length(max = 256), inner(length(min = 1, max = 128)))]
    pub plugin_ids: Vec<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":180,"context":"identity_access","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3bb3c983ea5d3b112e414cdc9c25de4a9e9d5978714ac41b75f2322463211052","st":[19,380,3],"unstructured":"no","semantic_type_hint":"unknown"} */ /// Optional exact exposure class; no arbitrary query language is accepted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exposure: Option<PublicObjectExposure>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetStatsInput {}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ListObjectsOutput {
    pub binding: SnapshotBinding,
    pub objects: Vec<DataStoreObjectRef>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct GetObjectOutput {
    pub binding: SnapshotBinding,
    pub object: DataStoreObject,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct QueryOutput {
    pub binding: SnapshotBinding,
    pub results: Vec<DataStoreObject>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct GetStatsOutput {
    pub binding: SnapshotBinding,
    pub object_count: usize,
    pub present_count: usize,
    pub withheld_count: usize,
    pub unobserved_count: usize,
    pub state_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ExportOutput {
    pub binding: SnapshotBinding,
    pub objects: Vec<DataStoreObject>,
}

pub struct DataStorePlugin;

impl DataStorePlugin {
    pub fn new() -> Self {
        Self
    }
}

impl Default for DataStorePlugin {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl StatePlugin for DataStorePlugin {
    fn name(&self) -> &str {
        "datastore"
    }

    fn version(&self) -> &str {
        "2.0.0"
    }

    fn schema(&self) -> Option<PluginSchema> {
        let mut schema = datastore_schema();
        super::common::oscal::ensure_category_metadata_fields(&mut schema);
        Some(schema.subsidiary(|capability| matches!(capability, "datastore.read")))
    }

    async fn calculate_diff(&self, _current: &Value, _desired: &Value) -> Result<StateDiff> {
        bail!("datastore is a read-only committed public projection index")
    }

    async fn apply_state(&self, _diff: &StateDiff) -> Result<ApplyResult> {
        bail!("datastore has no mutation or apply operation")
    }

    async fn verify_state(&self, _desired: &Value) -> Result<bool> {
        bail!("datastore has no desired-state verification operation")
    }

    async fn create_checkpoint(&self) -> Result<Checkpoint> {
        bail!("datastore does not own the SHM projection transaction")
    }

    async fn rollback(&self, _checkpoint: &Checkpoint) -> Result<()> {
        bail!("datastore does not own rollback")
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

pub(crate) fn datastore_schema() -> PluginSchema {
    use super::plugin_scaffold_helpers::method_decl_from_schemars_with_output;
    use op_state_store::SideEffect;

    let root = serde_json::to_value(schemars::schema_for!(DataStoreState))
        .expect("schemars schema serializes to JSON");
    let mut schema = super::schemars_adapter::plugin_schema_from_json(
        "datastore",
        "2.0.0",
        "Read-only index of manifest-pinned, policy-filtered committed public plugin state",
        &root,
    );
    schema.example = Some(simd_json::json!({
        "generation": 7,
        "catalog_hash": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "object_count": 1,
        "present_count": 1,
        "withheld_count": 0,
        "unobserved_count": 0,
        "state_bytes": 18,
        "objects": [{
            "plugin_id": "service",
            "object_path": "/org/opdbus/v1/plugins/service",
            "schema_hash": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "exposure": "present",
            "state_bytes": 18
        }]
    }));

    schema.methods.insert(
        "list_objects".into(),
        method_decl_from_schemars_with_output::<PluginSelection, ListObjectsOutput>(
            "list_objects",
            SideEffect::Read,
            true,
            "datastore.read",
            "obs.service.datastore.object.list@v2",
        ),
    );
    schema.methods.insert(
        "get_object".into(),
        method_decl_from_schemars_with_output::<GetObjectInput, GetObjectOutput>(
            "get_object",
            SideEffect::Read,
            true,
            "datastore.read",
            "obs.service.datastore.object.get@v2",
        ),
    );
    schema.methods.insert(
        "query".into(),
        method_decl_from_schemars_with_output::<QueryInput, QueryOutput>(
            "query",
            SideEffect::Read,
            true,
            "datastore.read",
            "obs.service.datastore.query@v2",
        ),
    );
    schema.methods.insert(
        "get_stats".into(),
        method_decl_from_schemars_with_output::<GetStatsInput, GetStatsOutput>(
            "get_stats",
            SideEffect::Read,
            true,
            "datastore.read",
            "obs.service.datastore.stats@v2",
        ),
    );
    schema.methods.insert(
        "export".into(),
        method_decl_from_schemars_with_output::<PluginSelection, ExportOutput>(
            "export",
            SideEffect::Read,
            true,
            "datastore.read",
            "obs.service.datastore.export@v2",
        ),
    );
    schema.capabilities.insert(
        "datastore.read".into(),
        op_state_store::CapabilityDecl {
            id: "datastore.read".into(),
            description: "Grants read-only access to sealed-schema-filtered public SHM projections through list_objects, get_object, query, get_stats and export.".into(),
        },
    );
    schema
}

inventory::submit! {
    crate::default_registry::PluginReg::new("datastore", |_ctx| std::sync::Arc::new(DataStorePlugin::new()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn five_method_contract_is_typed_and_read_only() {
        let schema = datastore_schema();
        assert_eq!(schema.version, "2.0.0");
        assert_eq!(schema.methods.len(), 5);
        for (name, method) in &schema.methods {
            assert_eq!(name, &method.name);
            assert_eq!(method.side_effect, op_state_store::SideEffect::Read);
            assert_eq!(
                serde_json::to_value(&method.args).unwrap()["type"],
                "object"
            );
            assert_eq!(
                serde_json::to_value(method.returns.as_ref().unwrap()).unwrap()["type"],
                "object"
            );
        }
    }

    #[tokio::test]
    async fn lifecycle_hooks_never_fabricate_success() {
        let plugin = DataStorePlugin::new();
        let empty = simd_json::json!({});
        assert!(plugin.calculate_diff(&empty, &empty).await.is_err());
        assert!(plugin.verify_state(&empty).await.is_err());
        assert!(plugin.create_checkpoint().await.is_err());
    }
}

// Source-owned Jev field context. Candidate classifications require review.
inventory::submit! {
    op_blob::field_context::PluginFieldContexts {
        plugin_id: "datastore",
        contract_sha256: "99cc88515f8a2f173cdf0cbbb8ca07d1d57ee7d8918538f7b5e629cdba49d80e",
        annotations_json: r####"{
"group#2c2093fd68a1357f303c137901619c155ed9416daa04335ff205a00afbb42923":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"structural_metadata","ip":[20,980],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2c2093fd68a1357f303c137901619c155ed9416daa04335ff205a00afbb42923","st":[57,870,3],"unstructured":"yes","targets":["method_result:export#/methods/export/returns/$defs/DataStoreObjectRef/properties/plugin_id","method_result:get_object#/methods/get_object/returns/$defs/DataStoreObjectRef/properties/plugin_id","method_result:list_objects#/methods/list_objects/returns/$defs/DataStoreObjectRef/properties/plugin_id","method_result:query#/methods/query/returns/$defs/DataStoreObjectRef/properties/plugin_id"]},
"group#bf41cdab0bcd7650a9e9ad74cac2522bd8ddc23f29ae525cc1b0c8e4f6bbb92a":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"structural_metadata","ip":[40,960],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"bf41cdab0bcd7650a9e9ad74cac2522bd8ddc23f29ae525cc1b0c8e4f6bbb92a","st":[57,590,3],"unstructured":"yes","targets":["method_result:export#/methods/export/returns/$defs/DataStoreObjectRef/properties/object_path","method_result:get_object#/methods/get_object/returns/$defs/DataStoreObjectRef/properties/object_path","method_result:list_objects#/methods/list_objects/returns/$defs/DataStoreObjectRef/properties/object_path","method_result:query#/methods/query/returns/$defs/DataStoreObjectRef/properties/object_path"]},
"group#28fa541f29ec2e45645080ca7f3c4175bf343ec7d00af46151418bdfe45107dc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"structural_metadata","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"28fa541f29ec2e45645080ca7f3c4175bf343ec7d00af46151418bdfe45107dc","st":[26,1000,3],"unstructured":"yes","targets":["method_result:export#/methods/export/returns/$defs/DataStoreObjectRef/properties/schema_hash","method_result:get_object#/methods/get_object/returns/$defs/DataStoreObjectRef/properties/schema_hash","method_result:list_objects#/methods/list_objects/returns/$defs/DataStoreObjectRef/properties/schema_hash","method_result:query#/methods/query/returns/$defs/DataStoreObjectRef/properties/schema_hash"]},
"group#9d58edb9551b6b549fed9597b0e787d189fbafede6338c37a8ddc221be6f97f0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"structural_metadata","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9d58edb9551b6b549fed9597b0e787d189fbafede6338c37a8ddc221be6f97f0","st":[65,740,3],"unstructured":"unresolved","targets":["method_result:export#/methods/export/returns/$defs/DataStoreObjectRef/properties/exposure","method_result:get_object#/methods/get_object/returns/$defs/DataStoreObjectRef/properties/exposure","method_result:list_objects#/methods/list_objects/returns/$defs/DataStoreObjectRef/properties/exposure","method_result:query#/methods/query/returns/$defs/DataStoreObjectRef/properties/exposure"]},
"group#9ea4a356faba3e6c5ac3ecca3401747fd7ba07cf2aecbba40035313e09e49a08":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"structural_metadata","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"9ea4a356faba3e6c5ac3ecca3401747fd7ba07cf2aecbba40035313e09e49a08","st":[62,990,3],"unstructured":"no","targets":["method_result:export#/methods/export/returns/$defs/DataStoreObjectRef/properties/state_bytes","method_result:get_object#/methods/get_object/returns/$defs/DataStoreObjectRef/properties/state_bytes","method_result:list_objects#/methods/list_objects/returns/$defs/DataStoreObjectRef/properties/state_bytes","method_result:query#/methods/query/returns/$defs/DataStoreObjectRef/properties/state_bytes"]},
"group#0a50e8f19278aac0ea822cd8585884efb60d43e1c7f226a0cd86befbe50355ab":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"structural_metadata","ip":[20,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"0a50e8f19278aac0ea822cd8585884efb60d43e1c7f226a0cd86befbe50355ab","st":[65,860,3],"unstructured":"unresolved","targets":["method_result:export#/methods/export/returns/$defs/DataStoreObject/properties/reference","method_result:get_object#/methods/get_object/returns/$defs/DataStoreObject/properties/reference","method_result:query#/methods/query/returns/$defs/DataStoreObject/properties/reference"]},
"group#c6132b7f5c4e77e7e664f210624c9662eb1b88ce5f9c2a782f07107c31f97b6f":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_2cce6fbde62d2997efd282ad_structured-v3_6","chunk_sha256":"0dcbb4154ea89794a22ce4a67582fb873922a3fcfa92d04a37fb97e8a43aa4a0","source_sha256":"4f9e277a177adbcca9527612ce450a33dc6096773fa229d413d801d196c61985","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_assessment-results_schema.json","version_id":"ver_2cce6fbde62d2997efd282ad"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":990,"context":"code_schema"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"c6132b7f5c4e77e7e664f210624c9662eb1b88ce5f9c2a782f07107c31f97b6f","st":[65,590,3],"unstructured":"yes","targets":["method_result:export#/methods/export/returns/$defs/DataStoreObject/properties/schema","method_result:get_object#/methods/get_object/returns/$defs/DataStoreObject/properties/schema","method_result:query#/methods/query/returns/$defs/DataStoreObject/properties/schema"]},
"group#e1b5877b99d7b3672536721b68b0bd0f372012a66c78cb658fd8b799306e1c2f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"arbitrary_content","ip":[170,830],"pii":[570,560]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"e1b5877b99d7b3672536721b68b0bd0f372012a66c78cb658fd8b799306e1c2f","st":[6,850,3],"unstructured":"yes","targets":["method_result:export#/methods/export/returns/$defs/DataStoreObject/properties/state","method_result:get_object#/methods/get_object/returns/$defs/DataStoreObject/properties/state","method_result:query#/methods/query/returns/$defs/DataStoreObject/properties/state"]},
"group#282a7f7ed0ec8666f3f785c591a40632dd348f53fafdf0815cfb8d10f6e84c56":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"structural_metadata","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"282a7f7ed0ec8666f3f785c591a40632dd348f53fafdf0815cfb8d10f6e84c56","st":[30,500,3],"unstructured":"no","targets":["method_result:export#/methods/export/returns/$defs/SnapshotBinding/properties/generation","method_result:get_object#/methods/get_object/returns/$defs/SnapshotBinding/properties/generation","method_result:get_stats#/methods/get_stats/returns/$defs/SnapshotBinding/properties/generation","method_result:list_objects#/methods/list_objects/returns/$defs/SnapshotBinding/properties/generation","method_result:query#/methods/query/returns/$defs/SnapshotBinding/properties/generation"]},
"group#65cd39688fdb8d7cfb11de3a0e533a8a2eda0cad528ffa548c47d266376dee89":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"structural_metadata","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"65cd39688fdb8d7cfb11de3a0e533a8a2eda0cad528ffa548c47d266376dee89","st":[26,980,3],"unstructured":"yes","targets":["method_result:export#/methods/export/returns/$defs/SnapshotBinding/properties/catalog_hash","method_result:get_object#/methods/get_object/returns/$defs/SnapshotBinding/properties/catalog_hash","method_result:get_stats#/methods/get_stats/returns/$defs/SnapshotBinding/properties/catalog_hash","method_result:list_objects#/methods/list_objects/returns/$defs/SnapshotBinding/properties/catalog_hash","method_result:query#/methods/query/returns/$defs/SnapshotBinding/properties/catalog_hash"]},
"group#3bb3c983ea5d3b112e414cdc9c25de4a9e9d5978714ac41b75f2322463211052":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":180,"context":"identity_access","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3bb3c983ea5d3b112e414cdc9c25de4a9e9d5978714ac41b75f2322463211052","st":[19,380,3],"unstructured":"no","targets":["method_input:query#/methods/query/args/properties/exposure"]},
"group#200a31a56e851e198cf2d250a5592ec53ebdc874c8fc5257c1c74ddcd2289de3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"structural_metadata","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"200a31a56e851e198cf2d250a5592ec53ebdc874c8fc5257c1c74ddcd2289de3","st":[26,1000,3],"unstructured":"yes","targets":["state#/fields/catalog_hash"]},
"group#7a154b13d6b17311e1e3f55835c9dd6069a2a27aa046f40e920806382796cda1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"structural_metadata","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7a154b13d6b17311e1e3f55835c9dd6069a2a27aa046f40e920806382796cda1","st":[30,870,3],"unstructured":"no","targets":["state#/fields/generation"]},
"group#a8f394a9e5d84757bc518ffd7e1b66a5cbc70c85beef8f7a41c3afc8a49ff41f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"structural_metadata","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"a8f394a9e5d84757bc518ffd7e1b66a5cbc70c85beef8f7a41c3afc8a49ff41f","st":[8,970,3],"unstructured":"no","targets":["state#/fields/object_count"]},
"group#a92c72df01234de2273968388993d75d44fd5fff5aec7542fcb0eed441a005b5":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_5110e9346585a29f0d050ece_structured-v3_1","chunk_sha256":"f1572e54bf9256b9751631bb036058f9d861982f9e035412022fa0615cc51cee","source_sha256":"99350de5e6f86864691ff87091a5ef07c0698abc1f5511e026a83c2a1f56b36e","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/docs/reference/third-party-result-schema-IBM-SCC.md","version_id":"ver_5110e9346585a29f0d050ece"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":780,"context":"structural_metadata"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"a92c72df01234de2273968388993d75d44fd5fff5aec7542fcb0eed441a005b5","st":[3,990,3],"unstructured":"yes","targets":["state#/fields/objects"]},
"group#98df2f13882ed34b9843798908e70c0d400fecc3ff32b480586c9272fdd99d1c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"structural_metadata","ip":[10,990],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"98df2f13882ed34b9843798908e70c0d400fecc3ff32b480586c9272fdd99d1c","st":[65,950,3],"unstructured":"yes","targets":["state#/fields/objects/field_type/array"]},
"group#c40c259bc5b1ec873bedb050193a0a9e0cb362664bc2be1299c0a397fa00481b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"structural_metadata","ip":[20,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c40c259bc5b1ec873bedb050193a0a9e0cb362664bc2be1299c0a397fa00481b","st":[70,320,3],"unstructured":"unresolved","targets":["state#/fields/objects/field_type/array/object/exposure"]},
"group#0c5054aef8e8a7f39c9cb9647a95ee6626343050f5932e5222d989723734a56d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"structural_metadata","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0c5054aef8e8a7f39c9cb9647a95ee6626343050f5932e5222d989723734a56d","st":[19,370,3],"unstructured":"unresolved","targets":["state#/fields/objects/field_type/array/object/exposure/field_type/one_of/0"]},
"group#b95acb213a028020aa5da43057d8b23315015186399e26ac959c6210941a24d6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"structural_metadata","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b95acb213a028020aa5da43057d8b23315015186399e26ac959c6210941a24d6","st":[58,430,3],"unstructured":"unresolved","targets":["state#/fields/objects/field_type/array/object/exposure/field_type/one_of/1"]},
"group#db6b7f780e9f4d68ccd401937ddfc012b83e983ac8118b5aaaf067fab8e2d540":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"structural_metadata","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"db6b7f780e9f4d68ccd401937ddfc012b83e983ac8118b5aaaf067fab8e2d540","st":[58,380,3],"unstructured":"unresolved","targets":["state#/fields/objects/field_type/array/object/exposure/field_type/one_of/2"]},
"group#5e3dd7202eb44ce3aafdc364649b46217ecc84d0564f56aa7f408d9aad15e619":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"structural_metadata","ip":[20,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5e3dd7202eb44ce3aafdc364649b46217ecc84d0564f56aa7f408d9aad15e619","st":[57,220,3],"unstructured":"yes","targets":["state#/fields/objects/field_type/array/object/object_path"]},
"group#dc88442feebfdf24aff6517faaf1315ec12fb4bce66960e0bb3f6f1a69a3f7bb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"structural_metadata","ip":[20,990],"pii":[30,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dc88442feebfdf24aff6517faaf1315ec12fb4bce66960e0bb3f6f1a69a3f7bb","st":[57,670,3],"unstructured":"yes","targets":["state#/fields/objects/field_type/array/object/plugin_id"]},
"group#159722e38b5af4cc40fd3bdedc2a5b55b11e3c2867adaeb2d982ac088a3fdcda":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"structural_metadata","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"159722e38b5af4cc40fd3bdedc2a5b55b11e3c2867adaeb2d982ac088a3fdcda","st":[26,1000,3],"unstructured":"yes","targets":["state#/fields/objects/field_type/array/object/schema_hash"]},
"group#007b9ab5ebb2d07076d7ca818dd4782c9c2c40e98b173a6464f5aa1d7f460bc4":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"structural_metadata","ip":[0,1000],"pii":[20,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"007b9ab5ebb2d07076d7ca818dd4782c9c2c40e98b173a6464f5aa1d7f460bc4","st":[62,900,3],"unstructured":"no","targets":["state#/fields/objects/field_type/array/object/state_bytes"]},
"group#356a938c58f25bab1ac2093ebd8fbc97b4167f506e07819dfe13a5681afa103d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"structural_metadata","ip":[0,1000],"pii":[10,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"356a938c58f25bab1ac2093ebd8fbc97b4167f506e07819dfe13a5681afa103d","st":[8,960,3],"unstructured":"no","targets":["state#/fields/present_count"]},
"group#c718d676c81149a6ab7c627a23fc29327066ce6e6f4bbdca75ca0793f3fe3ddb":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"structural_metadata","ip":[0,1000],"pii":[10,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"c718d676c81149a6ab7c627a23fc29327066ce6e6f4bbdca75ca0793f3fe3ddb","st":[62,910,3],"unstructured":"no","targets":["state#/fields/state_bytes"]},
"group#f24db38390ca3ec8cc57a9c8f7e0f87f0c15275293f39d76a728c1b30de99e1a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"structural_metadata","ip":[0,1000],"pii":[10,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"f24db38390ca3ec8cc57a9c8f7e0f87f0c15275293f39d76a728c1b30de99e1a","st":[8,960,3],"unstructured":"no","targets":["state#/fields/unobserved_count"]},
"group#38fc891ec4b59d35b0c56fb44b8b9472e60ae9443639fa11c1dc90062784f866":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"structural_metadata","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"38fc891ec4b59d35b0c56fb44b8b9472e60ae9443639fa11c1dc90062784f866","st":[8,980,3],"unstructured":"no","targets":["state#/fields/withheld_count"]},
"group#076ecd7daa9aa5f3851f2a591424c29bc22cd907629302db8889fbe78514f596":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"structural_metadata","ip":[30,970],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"076ecd7daa9aa5f3851f2a591424c29bc22cd907629302db8889fbe78514f596","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:export#/methods/export/args"]},
"group#aa59a2a67d571c560a7c0e8e847970c131eea7a65c86f7d154cb7adbb7014a75":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"code_schema","ip":[20,980],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"aa59a2a67d571c560a7c0e8e847970c131eea7a65c86f7d154cb7adbb7014a75","st":[58,1000,2],"unstructured":"no","targets":["method_input:export#/methods/export/args/additionalProperties"]},
"group#3f594f5c88c03e13275ea1f4d5f83aceeaeb032c2519a3247a4846a523504d9f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"structural_metadata","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3f594f5c88c03e13275ea1f4d5f83aceeaeb032c2519a3247a4846a523504d9f","st":[3,760,3],"unstructured":"yes","targets":["method_input:export#/methods/export/args/properties/plugin_ids"]},
"group#008976dfc4b38d6bc2f3a43f27b4a1e5799da7c95f8d37498a4c63446c268640":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"structural_metadata","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"008976dfc4b38d6bc2f3a43f27b4a1e5799da7c95f8d37498a4c63446c268640","st":[57,870,3],"unstructured":"yes","targets":["method_input:export#/methods/export/args/properties/plugin_ids/items"]},
"group#05120a6288e25f115ac82b374bfe972900d6c32f4e254124ee4c7e8cd0bcc605":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"structural_metadata","ip":[20,980],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"05120a6288e25f115ac82b374bfe972900d6c32f4e254124ee4c7e8cd0bcc605","st":[65,1000,2],"unstructured":"yes","targets":["method_result:export#/methods/export/returns"]},
"group#532edf7889e9221813ec0c22d2b7566cc3da659b0f374430e989a9869f21cc32":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_2cce6fbde62d2997efd282ad_structured-v3_0","chunk_sha256":"48dedab0ea5bbdb7da3531c487fadd72be6645371be888bd8c68471477cd42b6","source_sha256":"4f9e277a177adbcca9527612ce450a33dc6096773fa229d413d801d196c61985","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_assessment-results_schema.json","version_id":"ver_2cce6fbde62d2997efd282ad"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":390,"context":"code_schema"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"532edf7889e9221813ec0c22d2b7566cc3da659b0f374430e989a9869f21cc32","st":[65,900,3],"unstructured":"yes","targets":["method_result:export#/methods/export/returns/$defs/DataStoreObject","method_result:get_object#/methods/get_object/returns/$defs/DataStoreObject","method_result:query#/methods/query/returns/$defs/DataStoreObject"]},
"group#75737e7657334d86f690c14fade9ef13d5b6eb3653032cfb6362f9bf47f74fac":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"code_schema","ip":[20,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"75737e7657334d86f690c14fade9ef13d5b6eb3653032cfb6362f9bf47f74fac","st":[65,680,3],"unstructured":"yes","targets":["method_result:export#/methods/export/returns/$defs/DataStoreObjectRef","method_result:get_object#/methods/get_object/returns/$defs/DataStoreObjectRef","method_result:list_objects#/methods/list_objects/returns/$defs/DataStoreObjectRef","method_result:query#/methods/query/returns/$defs/DataStoreObjectRef"]},
"group#0f8cfbb9cf04b15b7261d87b9ae66ab05907c1fe438ac813dbf19ba8287266ae":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"code_schema","ip":[20,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0f8cfbb9cf04b15b7261d87b9ae66ab05907c1fe438ac813dbf19ba8287266ae","st":[58,860,3],"unstructured":"yes","targets":["method_input:query#/methods/query/args/$defs/PublicObjectExposure","method_result:export#/methods/export/returns/$defs/PublicObjectExposure","method_result:get_object#/methods/get_object/returns/$defs/PublicObjectExposure","method_result:list_objects#/methods/list_objects/returns/$defs/PublicObjectExposure","method_result:query#/methods/query/returns/$defs/PublicObjectExposure"]},
"group#ea6921096b68e211934a82b620d491852eafc8c9c0f2d46ec2e268b9d9d3c3be":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"structural_metadata","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ea6921096b68e211934a82b620d491852eafc8c9c0f2d46ec2e268b9d9d3c3be","st":[58,1000,2],"unstructured":"yes","targets":["method_input:query#/methods/query/args/$defs/PublicObjectExposure/oneOf/0","method_result:export#/methods/export/returns/$defs/PublicObjectExposure/oneOf/0","method_result:get_object#/methods/get_object/returns/$defs/PublicObjectExposure/oneOf/0","method_result:list_objects#/methods/list_objects/returns/$defs/PublicObjectExposure/oneOf/0","method_result:query#/methods/query/returns/$defs/PublicObjectExposure/oneOf/0"]},
"group#70e2db3d0a119207bc947adff6ae012bb559f0a5be895f335dfd92b5fcc13e28":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"structural_metadata","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"70e2db3d0a119207bc947adff6ae012bb559f0a5be895f335dfd92b5fcc13e28","st":[58,1000,2],"unstructured":"yes","targets":["method_input:query#/methods/query/args/$defs/PublicObjectExposure/oneOf/1","method_result:export#/methods/export/returns/$defs/PublicObjectExposure/oneOf/1","method_result:get_object#/methods/get_object/returns/$defs/PublicObjectExposure/oneOf/1","method_result:list_objects#/methods/list_objects/returns/$defs/PublicObjectExposure/oneOf/1","method_result:query#/methods/query/returns/$defs/PublicObjectExposure/oneOf/1"]},
"group#e2ba61facfafcad4de5a32f06271ea3acf8561bc379a2523d3dd5c0a573b7178":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"structural_metadata","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e2ba61facfafcad4de5a32f06271ea3acf8561bc379a2523d3dd5c0a573b7178","st":[58,1000,2],"unstructured":"yes","targets":["method_input:query#/methods/query/args/$defs/PublicObjectExposure/oneOf/2","method_result:export#/methods/export/returns/$defs/PublicObjectExposure/oneOf/2","method_result:get_object#/methods/get_object/returns/$defs/PublicObjectExposure/oneOf/2","method_result:list_objects#/methods/list_objects/returns/$defs/PublicObjectExposure/oneOf/2","method_result:query#/methods/query/returns/$defs/PublicObjectExposure/oneOf/2"]},
"group#155d3493855843f18b7187b55e53a561af97c00a33a2c98b53bc5353a99d988b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"structural_metadata","ip":[20,980],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"155d3493855843f18b7187b55e53a561af97c00a33a2c98b53bc5353a99d988b","st":[65,870,3],"unstructured":"yes","targets":["method_result:export#/methods/export/returns/$defs/SnapshotBinding","method_result:get_object#/methods/get_object/returns/$defs/SnapshotBinding","method_result:get_stats#/methods/get_stats/returns/$defs/SnapshotBinding","method_result:list_objects#/methods/list_objects/returns/$defs/SnapshotBinding","method_result:query#/methods/query/returns/$defs/SnapshotBinding"]},
"group#3ab437feed8105b170291b6ba3a773cf694bd11bdda6db5fde9ce28ab1b7495a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"structural_metadata","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3ab437feed8105b170291b6ba3a773cf694bd11bdda6db5fde9ce28ab1b7495a","st":[59,640,3],"unstructured":"unresolved","targets":["method_result:export#/methods/export/returns/properties/binding"]},
"group#1248c145fba902873d895b570204a5959689066c46ae3febf988b34db730ac79":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"structural_metadata","ip":[20,980],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1248c145fba902873d895b570204a5959689066c46ae3febf988b34db730ac79","st":[3,990,3],"unstructured":"yes","targets":["method_result:export#/methods/export/returns/properties/objects"]},
"group#9f8817c993055a01b4108a852872d0d62c10319ef05894929ac8e2e1d0894cf5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"structural_metadata","ip":[30,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9f8817c993055a01b4108a852872d0d62c10319ef05894929ac8e2e1d0894cf5","st":[59,1000,2],"unstructured":"yes","targets":["method_result:export#/methods/export/returns/properties/objects/items"]},
"group#3f3dc61fb65da98f91e34f5e023c62cc044668f74a0e143f75d43f56c26b2864":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"structural_metadata","ip":[20,980],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3f3dc61fb65da98f91e34f5e023c62cc044668f74a0e143f75d43f56c26b2864","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:get_object#/methods/get_object/args"]},
"group#78b5743b697a852ff929c06fdd6f9100126edb23a01c3c8b1d4c157e36f5c91b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"code_schema","ip":[30,980],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"78b5743b697a852ff929c06fdd6f9100126edb23a01c3c8b1d4c157e36f5c91b","st":[58,1000,2],"unstructured":"no","targets":["method_input:get_object#/methods/get_object/args/additionalProperties"]},
"group#432e79499ddf2a15e5c141da269826c40282fad1b5fc42b15de484bd9a890dd9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"structural_metadata","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"432e79499ddf2a15e5c141da269826c40282fad1b5fc42b15de484bd9a890dd9","st":[57,890,3],"unstructured":"yes","targets":["method_input:get_object#/methods/get_object/args/properties/plugin_id"]},
"group#e0790c9ec78cd644f4ffe4a5f21a31e2954153b022c873cff2c54f0fcfc96b50":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"code_schema","ip":[40,970],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e0790c9ec78cd644f4ffe4a5f21a31e2954153b022c873cff2c54f0fcfc96b50","st":[65,1000,2],"unstructured":"yes","targets":["method_result:get_object#/methods/get_object/returns"]},
"group#996a0cfd935cbfe2d4744d76d7a6a80f7dd9827e2a30f8bfe69674f9387a6dc4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"structural_metadata","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"996a0cfd935cbfe2d4744d76d7a6a80f7dd9827e2a30f8bfe69674f9387a6dc4","st":[65,570,3],"unstructured":"unresolved","targets":["method_result:get_object#/methods/get_object/returns/properties/binding"]},
"group#cfaee3e88a52c086bdf56610c119b1459113c00b69ec3f3413bd0959f50a9cb5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"structural_metadata","ip":[50,960],"pii":[250,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cfaee3e88a52c086bdf56610c119b1459113c00b69ec3f3413bd0959f50a9cb5","st":[65,670,3],"unstructured":"yes","targets":["method_result:get_object#/methods/get_object/returns/properties/object"]},
"group#ec547b2b59dd4a314fb4b6d729c30fc5862727381496e76788f01694b095d582":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"code_schema","ip":[20,980],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ec547b2b59dd4a314fb4b6d729c30fc5862727381496e76788f01694b095d582","st":[65,1000,2],"unstructured":"no","targets":["method_input:get_stats#/methods/get_stats/args"]},
"group#4b7fbc81e2e47aa244a057cfb57a0c0d3eb6d07e34d5ca1b8c1b00d1ed12a3b7":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"code_schema","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4b7fbc81e2e47aa244a057cfb57a0c0d3eb6d07e34d5ca1b8c1b00d1ed12a3b7","st":[58,1000,2],"unstructured":"no","targets":["method_input:get_stats#/methods/get_stats/args/additionalProperties"]},
"group#2414c35e82526f7c4f7b973535b2b92328e0e1ab95489bb879e8c6d0f4e6c7ac":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"code_schema","ip":[20,980],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2414c35e82526f7c4f7b973535b2b92328e0e1ab95489bb879e8c6d0f4e6c7ac","st":[65,1000,2],"unstructured":"yes","targets":["method_result:get_stats#/methods/get_stats/returns"]},
"group#bec43dfeb4c1b6f17e8d1900009cf0ec1b27e4134587294f7f19f8fe7b98622e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"structural_metadata","ip":[20,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bec43dfeb4c1b6f17e8d1900009cf0ec1b27e4134587294f7f19f8fe7b98622e","st":[59,600,3],"unstructured":"unresolved","targets":["method_result:get_stats#/methods/get_stats/returns/properties/binding"]},
"group#d67a1884fc9ba1bf3b443e9033db0a03b832203262110777138ef64a50a424f4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"d67a1884fc9ba1bf3b443e9033db0a03b832203262110777138ef64a50a424f4","st":[8,980,3],"unstructured":"no","targets":["method_result:get_stats#/methods/get_stats/returns/properties/object_count"]},
"group#80834221b6ad6ee9327aa5be648a805f649423cc8f2dfd6430d1ddad2ae7ec95":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"structural_metadata","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"80834221b6ad6ee9327aa5be648a805f649423cc8f2dfd6430d1ddad2ae7ec95","st":[8,980,3],"unstructured":"no","targets":["method_result:get_stats#/methods/get_stats/returns/properties/present_count"]},
"group#7434924bc6f3a99faddb22bcaf9c22af7aaff91bf39be6f91b965dd09b37b50d":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"7434924bc6f3a99faddb22bcaf9c22af7aaff91bf39be6f91b965dd09b37b50d","st":[62,930,3],"unstructured":"no","targets":["method_result:get_stats#/methods/get_stats/returns/properties/state_bytes"]},
"group#fe1a080eb344695929e5a02babd88f02008bc5a03e3697af08b6a8429dc250a2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"structural_metadata","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"fe1a080eb344695929e5a02babd88f02008bc5a03e3697af08b6a8429dc250a2","st":[8,980,3],"unstructured":"no","targets":["method_result:get_stats#/methods/get_stats/returns/properties/unobserved_count"]},
"group#2fe04e0cc58446e8fb233094e273ecbe9bb0b300d960b1d8bdd8da367391f98f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"2fe04e0cc58446e8fb233094e273ecbe9bb0b300d960b1d8bdd8da367391f98f","st":[8,960,3],"unstructured":"no","targets":["method_result:get_stats#/methods/get_stats/returns/properties/withheld_count"]},
"group#870d84a74c9cd56636cb9550d9eb749b5dbdfed69cfbb6d80b59ed632f9f23bb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"code_schema","ip":[30,970],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"870d84a74c9cd56636cb9550d9eb749b5dbdfed69cfbb6d80b59ed632f9f23bb","st":[65,1000,2],"unstructured":"no","targets":["method_input:list_objects#/methods/list_objects/args"]},
"group#dc141f12c112936a7c2cceda99cd3742e03ab937cfeb5716950c41e04548bb2f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"code_schema","ip":[20,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dc141f12c112936a7c2cceda99cd3742e03ab937cfeb5716950c41e04548bb2f","st":[58,1000,2],"unstructured":"no","targets":["method_input:list_objects#/methods/list_objects/args/additionalProperties"]},
"group#828bb7a4c9cf674b3a4510316275c77ffc154f5343302348ba84f186f5e00639":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"structural_metadata","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"828bb7a4c9cf674b3a4510316275c77ffc154f5343302348ba84f186f5e00639","st":[3,750,3],"unstructured":"unresolved","targets":["method_input:list_objects#/methods/list_objects/args/properties/plugin_ids"]},
"group#375b4842187756f9297c512e1d5b8b87db1859ffa9d9dc0344f8f5fefa7d2b6e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"structural_metadata","ip":[30,980],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"375b4842187756f9297c512e1d5b8b87db1859ffa9d9dc0344f8f5fefa7d2b6e","st":[57,880,3],"unstructured":"yes","targets":["method_input:list_objects#/methods/list_objects/args/properties/plugin_ids/items"]},
"group#809f070ca9c1e5908fa07d04cbc350da261a871cbfff74688e313dd56c561893":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"code_schema","ip":[20,980],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"809f070ca9c1e5908fa07d04cbc350da261a871cbfff74688e313dd56c561893","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:list_objects#/methods/list_objects/returns"]},
"group#9df86139c0394d60fcafb48b1a17fa49a8d73d2179183e0b706c6f85737d8c02":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"structural_metadata","ip":[20,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9df86139c0394d60fcafb48b1a17fa49a8d73d2179183e0b706c6f85737d8c02","st":[59,570,3],"unstructured":"unresolved","targets":["method_result:list_objects#/methods/list_objects/returns/properties/binding"]},
"group#ca42be9b9d59138df7eef88191b0a4630b8dbd59c8270d6f074ee0cdccfa5a41":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"code_schema","ip":[30,970],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ca42be9b9d59138df7eef88191b0a4630b8dbd59c8270d6f074ee0cdccfa5a41","st":[3,990,3],"unstructured":"yes","targets":["method_result:list_objects#/methods/list_objects/returns/properties/objects"]},
"group#cdbdd08f657d7b70503ad35869412c4315bcc9664844a84d9395e0af63e6850b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"code_schema","ip":[20,980],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cdbdd08f657d7b70503ad35869412c4315bcc9664844a84d9395e0af63e6850b","st":[59,1000,2],"unstructured":"yes","targets":["method_result:list_objects#/methods/list_objects/returns/properties/objects/items"]},
"group#f33b3cda19af7251b4545630e63d30179c2be35588d668bba8ff896f1216c400":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"code_schema","ip":[30,980],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f33b3cda19af7251b4545630e63d30179c2be35588d668bba8ff896f1216c400","st":[65,1000,2],"unstructured":"yes","targets":["method_input:query#/methods/query/args"]},
"group#8148f1e31c415bd0c27e03bc94557be293abb89692a77f0cc7d677ce90b8e696":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"code_schema","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8148f1e31c415bd0c27e03bc94557be293abb89692a77f0cc7d677ce90b8e696","st":[58,1000,2],"unstructured":"no","targets":["method_input:query#/methods/query/args/additionalProperties"]},
"group#ea3c75551119a9a3e750b36fcaae7075c22127af5bbde0c70bf11fe8350b4858":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"code_schema","ip":[30,980],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ea3c75551119a9a3e750b36fcaae7075c22127af5bbde0c70bf11fe8350b4858","st":[59,1000,2],"unstructured":"unresolved","targets":["method_input:query#/methods/query/args/properties/exposure/anyOf/0"]},
"group#d1dd6f074728e3e0f388924048028de5f6ae4f775eeef1196b6746a1eddafd89":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"code_schema","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d1dd6f074728e3e0f388924048028de5f6ae4f775eeef1196b6746a1eddafd89","st":[40,1000,2],"unstructured":"no","targets":["method_input:query#/methods/query/args/properties/exposure/anyOf/1"]},
"group#dc44b45fe7145feb884fdbd3a0d0946a9dceb8183ad791d4508bceea84c4469e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"code_schema","ip":[20,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dc44b45fe7145feb884fdbd3a0d0946a9dceb8183ad791d4508bceea84c4469e","st":[3,700,3],"unstructured":"unresolved","targets":["method_input:query#/methods/query/args/properties/plugin_ids"]},
"group#62f1a078ad917308657e884d20c7254160695ff85c0c55817c251a005d4fd777":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"structural_metadata","ip":[20,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"62f1a078ad917308657e884d20c7254160695ff85c0c55817c251a005d4fd777","st":[57,810,3],"unstructured":"yes","targets":["method_input:query#/methods/query/args/properties/plugin_ids/items"]},
"group#1e0f3e995a7b54005657ea1085888211bdff3f95eb64445776bbce1944398a1b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"code_schema","ip":[30,970],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1e0f3e995a7b54005657ea1085888211bdff3f95eb64445776bbce1944398a1b","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:query#/methods/query/returns"]},
"group#fd28adceb625b9945224ca1468e5abf7c9686875a6a936f37b092a6d5c85f8ea":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"code_schema","ip":[20,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fd28adceb625b9945224ca1468e5abf7c9686875a6a936f37b092a6d5c85f8ea","st":[59,720,3],"unstructured":"unresolved","targets":["method_result:query#/methods/query/returns/properties/binding"]},
"group#5fb819b63424f246c912a194ff91b8f3c6900a754976c3b92e3c4b9d867ab819":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_2cce6fbde62d2997efd282ad_structured-v3_0","chunk_sha256":"48dedab0ea5bbdb7da3531c487fadd72be6645371be888bd8c68471477cd42b6","source_sha256":"4f9e277a177adbcca9527612ce450a33dc6096773fa229d413d801d196c61985","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_assessment-results_schema.json","version_id":"ver_2cce6fbde62d2997efd282ad"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":490,"context":"code_schema"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"5fb819b63424f246c912a194ff91b8f3c6900a754976c3b92e3c4b9d867ab819","st":[3,1000,3],"unstructured":"yes","targets":["method_result:query#/methods/query/returns/properties/results"]},
"group#e1b8f06769062936ac6b94ab3f14a5b78d8a4608d8ee0d020c28f700135de3c3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"code_schema","ip":[30,970],"pii":[140,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e1b8f06769062936ac6b94ab3f14a5b78d8a4608d8ee0d020c28f700135de3c3","st":[59,1000,2],"unstructured":"yes","targets":["method_result:query#/methods/query/returns/properties/results/items"]}
}"####,
    }
}
// End source-owned Jev field context.
