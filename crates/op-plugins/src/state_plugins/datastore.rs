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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"structural_metadata","ip":[20,980],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"02367d3216aba21de94f61f98a57987961fa3b98e127f2e0cbf55167c3c44b83","st":[57,870,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub plugin_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"structural_metadata","ip":[40,960],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"767cc7e0b4a8b962ca0ffeb6ded67906db777bbe02ae76c91ce191b0e56fe249","st":[57,590,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub object_path: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"structural_metadata","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"6e5c0233995b2f9ae03424b33ea68f7724af347e72329fbf238de0a3c4da6122","st":[26,1000,3],"unstructured":"yes","semantic_type_hint":"hash_digest"} */ pub schema_hash: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"structural_metadata","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5d93cb418ad800aa4366c149071967022dc2877b3c5ee96f5197437f3e0ff3b0","st":[65,740,3],"unstructured":"unresolved","semantic_type_hint":"structured_record"} */ pub exposure: PublicObjectExposure,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"structural_metadata","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"9366a9a90ba76e54f48c75f7adb514175ecc3f099f748ac3ba75bb72ec204de3","st":[62,990,3],"unstructured":"no","semantic_type_hint":"size"} */ pub state_bytes: u64,
}

/// Schema-owned dynamic content inside a typed, generation-bound envelope.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct DataStoreObject {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"structural_metadata","ip":[20,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"e800ca09f025226f50ec843937e9368fd42c116f43027eaa292a7e7b8cebdae4","st":[65,860,3],"unstructured":"unresolved","semantic_type_hint":"structured_record"} */ pub reference: DataStoreObjectRef,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_2cce6fbde62d2997efd282ad_structured-v3_6","chunk_sha256":"0dcbb4154ea89794a22ce4a67582fb873922a3fcfa92d04a37fb97e8a43aa4a0","source_sha256":"4f9e277a177adbcca9527612ce450a33dc6096773fa229d413d801d196c61985","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_assessment-results_schema.json","version_id":"ver_2cce6fbde62d2997efd282ad"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":990,"context":"code_schema"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"daf87fb16b57dd2c57ec7a71efaf64583668b805178677f3eee212aea235162b","st":[65,590,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Structurally exact JSON parsed from the manifest-pinned sealed plugin
    /// schema. `reference.schema_hash` binds it to the original sealed bytes.
    pub schema: serde_json::Value,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"arbitrary_content","ip":[170,830],"pii":[570,560]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"14dc6b4ceca08bcbd4161b652227087b049fe522bfdc3b8dc737a055927dbf2a","st":[6,850,3],"unstructured":"yes","semantic_type_hint":"content_payload"} */ /// Policy-filtered committed state. `None` is explained by `exposure`.
    pub state: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SnapshotBinding {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"structural_metadata","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"07d14a14d3f138857582f680631ba126ee6485c79327612ce00997f6484b29df","st":[30,500,3],"unstructured":"no","semantic_type_hint":"unknown"} */ pub generation: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"structural_metadata","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"1865918127cd490bb0e7318f1897da87995dc16964de6a6719014de116c774d4","st":[26,980,3],"unstructured":"yes","semantic_type_hint":"hash_digest"} */ pub catalog_hash: String,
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":180,"context":"identity_access","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bbffa830a39adfc7ea40e46f7da7e1c21625dc083892546034027c6abc8c4ea6","st":[19,380,3],"unstructured":"no","semantic_type_hint":"unknown"} */ /// Optional exact exposure class; no arbitrary query language is accepted.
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
"group#02367d3216aba21de94f61f98a57987961fa3b98e127f2e0cbf55167c3c44b83":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"structural_metadata","ip":[20,980],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"02367d3216aba21de94f61f98a57987961fa3b98e127f2e0cbf55167c3c44b83","st":[57,870,3],"unstructured":"yes","targets":["method_result:export#/methods/export/returns/$defs/DataStoreObjectRef/properties/plugin_id","method_result:get_object#/methods/get_object/returns/$defs/DataStoreObjectRef/properties/plugin_id","method_result:list_objects#/methods/list_objects/returns/$defs/DataStoreObjectRef/properties/plugin_id","method_result:query#/methods/query/returns/$defs/DataStoreObjectRef/properties/plugin_id"]},
"group#767cc7e0b4a8b962ca0ffeb6ded67906db777bbe02ae76c91ce191b0e56fe249":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"structural_metadata","ip":[40,960],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"767cc7e0b4a8b962ca0ffeb6ded67906db777bbe02ae76c91ce191b0e56fe249","st":[57,590,3],"unstructured":"yes","targets":["method_result:export#/methods/export/returns/$defs/DataStoreObjectRef/properties/object_path","method_result:get_object#/methods/get_object/returns/$defs/DataStoreObjectRef/properties/object_path","method_result:list_objects#/methods/list_objects/returns/$defs/DataStoreObjectRef/properties/object_path","method_result:query#/methods/query/returns/$defs/DataStoreObjectRef/properties/object_path"]},
"group#6e5c0233995b2f9ae03424b33ea68f7724af347e72329fbf238de0a3c4da6122":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"structural_metadata","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"6e5c0233995b2f9ae03424b33ea68f7724af347e72329fbf238de0a3c4da6122","st":[26,1000,3],"unstructured":"yes","targets":["method_result:export#/methods/export/returns/$defs/DataStoreObjectRef/properties/schema_hash","method_result:get_object#/methods/get_object/returns/$defs/DataStoreObjectRef/properties/schema_hash","method_result:list_objects#/methods/list_objects/returns/$defs/DataStoreObjectRef/properties/schema_hash","method_result:query#/methods/query/returns/$defs/DataStoreObjectRef/properties/schema_hash"]},
"group#5d93cb418ad800aa4366c149071967022dc2877b3c5ee96f5197437f3e0ff3b0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"structural_metadata","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5d93cb418ad800aa4366c149071967022dc2877b3c5ee96f5197437f3e0ff3b0","st":[65,740,3],"unstructured":"unresolved","targets":["method_result:export#/methods/export/returns/$defs/DataStoreObjectRef/properties/exposure","method_result:get_object#/methods/get_object/returns/$defs/DataStoreObjectRef/properties/exposure","method_result:list_objects#/methods/list_objects/returns/$defs/DataStoreObjectRef/properties/exposure","method_result:query#/methods/query/returns/$defs/DataStoreObjectRef/properties/exposure"]},
"group#9366a9a90ba76e54f48c75f7adb514175ecc3f099f748ac3ba75bb72ec204de3":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"structural_metadata","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"9366a9a90ba76e54f48c75f7adb514175ecc3f099f748ac3ba75bb72ec204de3","st":[62,990,3],"unstructured":"no","targets":["method_result:export#/methods/export/returns/$defs/DataStoreObjectRef/properties/state_bytes","method_result:get_object#/methods/get_object/returns/$defs/DataStoreObjectRef/properties/state_bytes","method_result:list_objects#/methods/list_objects/returns/$defs/DataStoreObjectRef/properties/state_bytes","method_result:query#/methods/query/returns/$defs/DataStoreObjectRef/properties/state_bytes"]},
"group#e800ca09f025226f50ec843937e9368fd42c116f43027eaa292a7e7b8cebdae4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"structural_metadata","ip":[20,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"e800ca09f025226f50ec843937e9368fd42c116f43027eaa292a7e7b8cebdae4","st":[65,860,3],"unstructured":"unresolved","targets":["method_result:export#/methods/export/returns/$defs/DataStoreObject/properties/reference","method_result:get_object#/methods/get_object/returns/$defs/DataStoreObject/properties/reference","method_result:query#/methods/query/returns/$defs/DataStoreObject/properties/reference"]},
"group#daf87fb16b57dd2c57ec7a71efaf64583668b805178677f3eee212aea235162b":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_2cce6fbde62d2997efd282ad_structured-v3_6","chunk_sha256":"0dcbb4154ea89794a22ce4a67582fb873922a3fcfa92d04a37fb97e8a43aa4a0","source_sha256":"4f9e277a177adbcca9527612ce450a33dc6096773fa229d413d801d196c61985","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_assessment-results_schema.json","version_id":"ver_2cce6fbde62d2997efd282ad"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":990,"context":"code_schema"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"daf87fb16b57dd2c57ec7a71efaf64583668b805178677f3eee212aea235162b","st":[65,590,3],"unstructured":"yes","targets":["method_result:export#/methods/export/returns/$defs/DataStoreObject/properties/schema","method_result:get_object#/methods/get_object/returns/$defs/DataStoreObject/properties/schema","method_result:query#/methods/query/returns/$defs/DataStoreObject/properties/schema"]},
"group#14dc6b4ceca08bcbd4161b652227087b049fe522bfdc3b8dc737a055927dbf2a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"arbitrary_content","ip":[170,830],"pii":[570,560]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"14dc6b4ceca08bcbd4161b652227087b049fe522bfdc3b8dc737a055927dbf2a","st":[6,850,3],"unstructured":"yes","targets":["method_result:export#/methods/export/returns/$defs/DataStoreObject/properties/state","method_result:get_object#/methods/get_object/returns/$defs/DataStoreObject/properties/state","method_result:query#/methods/query/returns/$defs/DataStoreObject/properties/state"]},
"group#07d14a14d3f138857582f680631ba126ee6485c79327612ce00997f6484b29df":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"structural_metadata","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"07d14a14d3f138857582f680631ba126ee6485c79327612ce00997f6484b29df","st":[30,500,3],"unstructured":"no","targets":["method_result:export#/methods/export/returns/$defs/SnapshotBinding/properties/generation","method_result:get_object#/methods/get_object/returns/$defs/SnapshotBinding/properties/generation","method_result:get_stats#/methods/get_stats/returns/$defs/SnapshotBinding/properties/generation","method_result:list_objects#/methods/list_objects/returns/$defs/SnapshotBinding/properties/generation","method_result:query#/methods/query/returns/$defs/SnapshotBinding/properties/generation"]},
"group#1865918127cd490bb0e7318f1897da87995dc16964de6a6719014de116c774d4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"structural_metadata","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"1865918127cd490bb0e7318f1897da87995dc16964de6a6719014de116c774d4","st":[26,980,3],"unstructured":"yes","targets":["method_result:export#/methods/export/returns/$defs/SnapshotBinding/properties/catalog_hash","method_result:get_object#/methods/get_object/returns/$defs/SnapshotBinding/properties/catalog_hash","method_result:get_stats#/methods/get_stats/returns/$defs/SnapshotBinding/properties/catalog_hash","method_result:list_objects#/methods/list_objects/returns/$defs/SnapshotBinding/properties/catalog_hash","method_result:query#/methods/query/returns/$defs/SnapshotBinding/properties/catalog_hash"]},
"group#bbffa830a39adfc7ea40e46f7da7e1c21625dc083892546034027c6abc8c4ea6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":180,"context":"identity_access","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bbffa830a39adfc7ea40e46f7da7e1c21625dc083892546034027c6abc8c4ea6","st":[19,380,3],"unstructured":"no","targets":["method_input:query#/methods/query/args/properties/exposure"]},
"group#c1cbcc7096955155a588c7525cbca324c9799fab6b6c52b00bc4851507710d3e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"structural_metadata","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"c1cbcc7096955155a588c7525cbca324c9799fab6b6c52b00bc4851507710d3e","st":[26,1000,3],"unstructured":"yes","targets":["state#/fields/catalog_hash"]},
"group#9f3c1f6d16441d1226c1a312ccc6cba7d1048f3d7dc6f7509ddd300c73a7358b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"structural_metadata","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9f3c1f6d16441d1226c1a312ccc6cba7d1048f3d7dc6f7509ddd300c73a7358b","st":[30,870,3],"unstructured":"no","targets":["state#/fields/generation"]},
"group#fd10cac4897255f50e89caa1934144b4bd851794fa62c6c29dda853537b79adc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"structural_metadata","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"fd10cac4897255f50e89caa1934144b4bd851794fa62c6c29dda853537b79adc","st":[8,970,3],"unstructured":"no","targets":["state#/fields/object_count"]},
"group#efbf61c3ba5afc7abcb9c99ad6cda28600f9d8884d2d6a03886f052d371f9e7f":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_5110e9346585a29f0d050ece_structured-v3_1","chunk_sha256":"f1572e54bf9256b9751631bb036058f9d861982f9e035412022fa0615cc51cee","source_sha256":"99350de5e6f86864691ff87091a5ef07c0698abc1f5511e026a83c2a1f56b36e","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/docs/reference/third-party-result-schema-IBM-SCC.md","version_id":"ver_5110e9346585a29f0d050ece"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":780,"context":"structural_metadata"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"efbf61c3ba5afc7abcb9c99ad6cda28600f9d8884d2d6a03886f052d371f9e7f","st":[3,990,3],"unstructured":"yes","targets":["state#/fields/objects"]},
"group#b6e996c99bb3debc12f49be3ecbe852295f2607f623e6e8071ea903c091b7544":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"structural_metadata","ip":[10,990],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b6e996c99bb3debc12f49be3ecbe852295f2607f623e6e8071ea903c091b7544","st":[65,950,3],"unstructured":"yes","targets":["state#/fields/objects/field_type/array"]},
"group#91343270308f78197714ebd12172f27eabde4cdf6b9bd724572b67cc4cd2bf2d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"structural_metadata","ip":[20,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"91343270308f78197714ebd12172f27eabde4cdf6b9bd724572b67cc4cd2bf2d","st":[70,320,3],"unstructured":"unresolved","targets":["state#/fields/objects/field_type/array/object/exposure"]},
"group#908536e79f3fa80d676e392b27f38ee78172ea31aef1df010b00cae0fdaff13d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"structural_metadata","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"908536e79f3fa80d676e392b27f38ee78172ea31aef1df010b00cae0fdaff13d","st":[19,370,3],"unstructured":"unresolved","targets":["state#/fields/objects/field_type/array/object/exposure/field_type/one_of/0"]},
"group#7a45cf09004233220568e5982ae05422adb1b5d3b3848c08c2f2e70db2e30dc3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"structural_metadata","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7a45cf09004233220568e5982ae05422adb1b5d3b3848c08c2f2e70db2e30dc3","st":[58,430,3],"unstructured":"unresolved","targets":["state#/fields/objects/field_type/array/object/exposure/field_type/one_of/1"]},
"group#14960a4125fe1ea0eeee0a132993816a9ab1576e006992dac8db1675a64a2164":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"structural_metadata","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"14960a4125fe1ea0eeee0a132993816a9ab1576e006992dac8db1675a64a2164","st":[58,380,3],"unstructured":"unresolved","targets":["state#/fields/objects/field_type/array/object/exposure/field_type/one_of/2"]},
"group#b1c4a5b1cd54834b283881b14aab9aefa45c134a00c340547588e00864e63bbc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"structural_metadata","ip":[20,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b1c4a5b1cd54834b283881b14aab9aefa45c134a00c340547588e00864e63bbc","st":[57,220,3],"unstructured":"yes","targets":["state#/fields/objects/field_type/array/object/object_path"]},
"group#8992d8e0c36d83df9ea9c669ad58cd32637958512f7061de65d9edb9d370c68b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"structural_metadata","ip":[20,990],"pii":[30,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8992d8e0c36d83df9ea9c669ad58cd32637958512f7061de65d9edb9d370c68b","st":[57,670,3],"unstructured":"yes","targets":["state#/fields/objects/field_type/array/object/plugin_id"]},
"group#b4c0c88d4542a52ad20b4d84e4541f71547a4d9359ecb950f035837cb8f821aa":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"structural_metadata","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"b4c0c88d4542a52ad20b4d84e4541f71547a4d9359ecb950f035837cb8f821aa","st":[26,1000,3],"unstructured":"yes","targets":["state#/fields/objects/field_type/array/object/schema_hash"]},
"group#9b64bd453d8ad386ec42e0f6cdf53e102eb79ab9d0d81001a8728f3a6cfaa49c":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"structural_metadata","ip":[0,1000],"pii":[20,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"9b64bd453d8ad386ec42e0f6cdf53e102eb79ab9d0d81001a8728f3a6cfaa49c","st":[62,900,3],"unstructured":"no","targets":["state#/fields/objects/field_type/array/object/state_bytes"]},
"group#244d04b1f39409f00d790ced17e8a9aa778c8d11016cc44311a062798af5fc8f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"structural_metadata","ip":[0,1000],"pii":[10,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"244d04b1f39409f00d790ced17e8a9aa778c8d11016cc44311a062798af5fc8f","st":[8,960,3],"unstructured":"no","targets":["state#/fields/present_count"]},
"group#99e45753e5e0968f1f707950198d53b2dc9a5cac3191dcb23ee631fa65c09aca":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"structural_metadata","ip":[0,1000],"pii":[10,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"99e45753e5e0968f1f707950198d53b2dc9a5cac3191dcb23ee631fa65c09aca","st":[62,910,3],"unstructured":"no","targets":["state#/fields/state_bytes"]},
"group#e093e36dab2e3178c92f8f1586576daa1dddc3760681e33e634ee737f4b14ae0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"structural_metadata","ip":[0,1000],"pii":[10,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"e093e36dab2e3178c92f8f1586576daa1dddc3760681e33e634ee737f4b14ae0","st":[8,960,3],"unstructured":"no","targets":["state#/fields/unobserved_count"]},
"group#0d7c80af9daf12eeab2b1357df3fed49afdc4b2bb33bd04de8e1980e3b4d2283":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"structural_metadata","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"0d7c80af9daf12eeab2b1357df3fed49afdc4b2bb33bd04de8e1980e3b4d2283","st":[8,980,3],"unstructured":"no","targets":["state#/fields/withheld_count"]},
"group#28fbf6708dcf1d8d08ad8e7d60e95ef399d56c9d00d9a0b60bcc2789d5e7514f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"structural_metadata","ip":[30,970],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"28fbf6708dcf1d8d08ad8e7d60e95ef399d56c9d00d9a0b60bcc2789d5e7514f","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:export#/methods/export/args"]},
"group#2063b368619a22e872a998333d82f3fc10b696d3ede459b66f477eb0b85b6a5e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"code_schema","ip":[20,980],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2063b368619a22e872a998333d82f3fc10b696d3ede459b66f477eb0b85b6a5e","st":[58,1000,2],"unstructured":"no","targets":["method_input:export#/methods/export/args/additionalProperties"]},
"group#3f76bd01d46d7190e66ebe6ab8df2c4b61b8d38e243a3a99b5def41da2f5be34":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"structural_metadata","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3f76bd01d46d7190e66ebe6ab8df2c4b61b8d38e243a3a99b5def41da2f5be34","st":[3,760,3],"unstructured":"yes","targets":["method_input:export#/methods/export/args/properties/plugin_ids"]},
"group#db6463411ea2ee72657608629206aa7aa13ce505e172208eba130ba9f6ed3ecc":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"structural_metadata","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"db6463411ea2ee72657608629206aa7aa13ce505e172208eba130ba9f6ed3ecc","st":[57,870,3],"unstructured":"yes","targets":["method_input:export#/methods/export/args/properties/plugin_ids/items"]},
"group#ac247a6d8ad704e16664035f8f4193fa2cd92c3c61bf2b87eabad4ae74ced72f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"structural_metadata","ip":[20,980],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ac247a6d8ad704e16664035f8f4193fa2cd92c3c61bf2b87eabad4ae74ced72f","st":[65,1000,2],"unstructured":"yes","targets":["method_result:export#/methods/export/returns"]},
"group#c2cef46d3bdc0ad965eb0df5f7a163701a10e053100bb2cf6866c4fd9b602463":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_2cce6fbde62d2997efd282ad_structured-v3_0","chunk_sha256":"48dedab0ea5bbdb7da3531c487fadd72be6645371be888bd8c68471477cd42b6","source_sha256":"4f9e277a177adbcca9527612ce450a33dc6096773fa229d413d801d196c61985","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_assessment-results_schema.json","version_id":"ver_2cce6fbde62d2997efd282ad"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":390,"context":"code_schema"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"c2cef46d3bdc0ad965eb0df5f7a163701a10e053100bb2cf6866c4fd9b602463","st":[65,900,3],"unstructured":"yes","targets":["method_result:export#/methods/export/returns/$defs/DataStoreObject","method_result:get_object#/methods/get_object/returns/$defs/DataStoreObject","method_result:query#/methods/query/returns/$defs/DataStoreObject"]},
"group#347aa38e4854ad3b93a740e76a1b81c4d25ccb18ccce031c44312097f6e09c36":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"code_schema","ip":[20,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"347aa38e4854ad3b93a740e76a1b81c4d25ccb18ccce031c44312097f6e09c36","st":[65,680,3],"unstructured":"yes","targets":["method_result:export#/methods/export/returns/$defs/DataStoreObjectRef","method_result:get_object#/methods/get_object/returns/$defs/DataStoreObjectRef","method_result:list_objects#/methods/list_objects/returns/$defs/DataStoreObjectRef","method_result:query#/methods/query/returns/$defs/DataStoreObjectRef"]},
"group#19acfbd5444bbb0315a2f48b0f05528323ef120cb2e1c4194ad37d745f701c43":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"code_schema","ip":[20,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"19acfbd5444bbb0315a2f48b0f05528323ef120cb2e1c4194ad37d745f701c43","st":[58,860,3],"unstructured":"yes","targets":["method_input:query#/methods/query/args/$defs/PublicObjectExposure","method_result:export#/methods/export/returns/$defs/PublicObjectExposure","method_result:get_object#/methods/get_object/returns/$defs/PublicObjectExposure","method_result:list_objects#/methods/list_objects/returns/$defs/PublicObjectExposure","method_result:query#/methods/query/returns/$defs/PublicObjectExposure"]},
"group#c43a5209b8f9ffbe2aeada9391ee8ab317068843e5ca3cd14e27b9de16b7b8e2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"structural_metadata","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c43a5209b8f9ffbe2aeada9391ee8ab317068843e5ca3cd14e27b9de16b7b8e2","st":[58,1000,2],"unstructured":"yes","targets":["method_input:query#/methods/query/args/$defs/PublicObjectExposure/oneOf/0","method_result:export#/methods/export/returns/$defs/PublicObjectExposure/oneOf/0","method_result:get_object#/methods/get_object/returns/$defs/PublicObjectExposure/oneOf/0","method_result:list_objects#/methods/list_objects/returns/$defs/PublicObjectExposure/oneOf/0","method_result:query#/methods/query/returns/$defs/PublicObjectExposure/oneOf/0"]},
"group#23b3c731b788229f6ebb3b4c4cf71b6202209bb141d9e85900163d64d4081036":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"structural_metadata","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"23b3c731b788229f6ebb3b4c4cf71b6202209bb141d9e85900163d64d4081036","st":[58,1000,2],"unstructured":"yes","targets":["method_input:query#/methods/query/args/$defs/PublicObjectExposure/oneOf/1","method_result:export#/methods/export/returns/$defs/PublicObjectExposure/oneOf/1","method_result:get_object#/methods/get_object/returns/$defs/PublicObjectExposure/oneOf/1","method_result:list_objects#/methods/list_objects/returns/$defs/PublicObjectExposure/oneOf/1","method_result:query#/methods/query/returns/$defs/PublicObjectExposure/oneOf/1"]},
"group#68f4d2981808f9289cdb251001b3bbe6a45e1998c733c3286ca3336745fe36f4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"structural_metadata","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"68f4d2981808f9289cdb251001b3bbe6a45e1998c733c3286ca3336745fe36f4","st":[58,1000,2],"unstructured":"yes","targets":["method_input:query#/methods/query/args/$defs/PublicObjectExposure/oneOf/2","method_result:export#/methods/export/returns/$defs/PublicObjectExposure/oneOf/2","method_result:get_object#/methods/get_object/returns/$defs/PublicObjectExposure/oneOf/2","method_result:list_objects#/methods/list_objects/returns/$defs/PublicObjectExposure/oneOf/2","method_result:query#/methods/query/returns/$defs/PublicObjectExposure/oneOf/2"]},
"group#c91ff184775f4759d9636089148f0e2cf82a43bf2e9e65cf4dcba16d1014adb4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"structural_metadata","ip":[20,980],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c91ff184775f4759d9636089148f0e2cf82a43bf2e9e65cf4dcba16d1014adb4","st":[65,870,3],"unstructured":"yes","targets":["method_result:export#/methods/export/returns/$defs/SnapshotBinding","method_result:get_object#/methods/get_object/returns/$defs/SnapshotBinding","method_result:get_stats#/methods/get_stats/returns/$defs/SnapshotBinding","method_result:list_objects#/methods/list_objects/returns/$defs/SnapshotBinding","method_result:query#/methods/query/returns/$defs/SnapshotBinding"]},
"group#2d79392efed943972567c3dd80e6087ff469ff1e9af2e144fa59e4ee78ecd5a0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"structural_metadata","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2d79392efed943972567c3dd80e6087ff469ff1e9af2e144fa59e4ee78ecd5a0","st":[59,640,3],"unstructured":"unresolved","targets":["method_result:export#/methods/export/returns/properties/binding"]},
"group#ed752fc4471df33746c49b2a71e809994f05a11dc148a0510d205909a1b7b06f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"structural_metadata","ip":[20,980],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ed752fc4471df33746c49b2a71e809994f05a11dc148a0510d205909a1b7b06f","st":[3,990,3],"unstructured":"yes","targets":["method_result:export#/methods/export/returns/properties/objects"]},
"group#44467776182e09b247f583975a5979189f230fe6709bad292ecd9785e42c1307":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"structural_metadata","ip":[30,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"44467776182e09b247f583975a5979189f230fe6709bad292ecd9785e42c1307","st":[59,1000,2],"unstructured":"yes","targets":["method_result:export#/methods/export/returns/properties/objects/items"]},
"group#e7584b9e89ade5284d164e60bf9d70820caa52e8d76ee5b1a97ab5cd8c980063":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"structural_metadata","ip":[20,980],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e7584b9e89ade5284d164e60bf9d70820caa52e8d76ee5b1a97ab5cd8c980063","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:get_object#/methods/get_object/args"]},
"group#1ca80467cfc0863cccdc7ab901690a5d8be4159448cad6453593ed4316360671":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"code_schema","ip":[30,980],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1ca80467cfc0863cccdc7ab901690a5d8be4159448cad6453593ed4316360671","st":[58,1000,2],"unstructured":"no","targets":["method_input:get_object#/methods/get_object/args/additionalProperties"]},
"group#fd3644be700b2b0c62f717e73b078b669a8d23aa5e512d7747c38ee0f4e801d4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"structural_metadata","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fd3644be700b2b0c62f717e73b078b669a8d23aa5e512d7747c38ee0f4e801d4","st":[57,890,3],"unstructured":"yes","targets":["method_input:get_object#/methods/get_object/args/properties/plugin_id"]},
"group#c5612869859d7767734ff6f6b9ee87b73f808f9fb9251e6df7f24a16bb6ee42e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"code_schema","ip":[40,970],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c5612869859d7767734ff6f6b9ee87b73f808f9fb9251e6df7f24a16bb6ee42e","st":[65,1000,2],"unstructured":"yes","targets":["method_result:get_object#/methods/get_object/returns"]},
"group#e3bf5424f84bcfabb5ea0dc58abbfc1979ea7b2c8763fef1e2df0305ae16450b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"structural_metadata","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e3bf5424f84bcfabb5ea0dc58abbfc1979ea7b2c8763fef1e2df0305ae16450b","st":[65,570,3],"unstructured":"unresolved","targets":["method_result:get_object#/methods/get_object/returns/properties/binding"]},
"group#da1110522dc4e9153f397a8c923a2d9181e0da0357cfff4875e7765741f3819b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"structural_metadata","ip":[50,960],"pii":[250,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"da1110522dc4e9153f397a8c923a2d9181e0da0357cfff4875e7765741f3819b","st":[65,670,3],"unstructured":"yes","targets":["method_result:get_object#/methods/get_object/returns/properties/object"]},
"group#99773b259a00d210b73d58cf025a1fcfa154a6618ff31507d5bbf36ff1218af4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"code_schema","ip":[20,980],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"99773b259a00d210b73d58cf025a1fcfa154a6618ff31507d5bbf36ff1218af4","st":[65,1000,2],"unstructured":"no","targets":["method_input:get_stats#/methods/get_stats/args"]},
"group#9f0b7344757707c28e2d73e2be3fe9e96289b4e619f2e051c02dd16c15a372fc":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"code_schema","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9f0b7344757707c28e2d73e2be3fe9e96289b4e619f2e051c02dd16c15a372fc","st":[58,1000,2],"unstructured":"no","targets":["method_input:get_stats#/methods/get_stats/args/additionalProperties"]},
"group#85dcc9042f08baa64d8f86ab88111085effbb90f75f768d67b7aedea5aedfb66":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"code_schema","ip":[20,980],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"85dcc9042f08baa64d8f86ab88111085effbb90f75f768d67b7aedea5aedfb66","st":[65,1000,2],"unstructured":"yes","targets":["method_result:get_stats#/methods/get_stats/returns"]},
"group#c3c1a4f3982cbc5ef61f253d7d606aff62f25536a67c98da91d64ec6059fa104":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"structural_metadata","ip":[20,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c3c1a4f3982cbc5ef61f253d7d606aff62f25536a67c98da91d64ec6059fa104","st":[59,600,3],"unstructured":"unresolved","targets":["method_result:get_stats#/methods/get_stats/returns/properties/binding"]},
"group#41778134dfce83fe7931564e48b3d6447549319d8295b1f9a650005b42131924":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"41778134dfce83fe7931564e48b3d6447549319d8295b1f9a650005b42131924","st":[8,980,3],"unstructured":"no","targets":["method_result:get_stats#/methods/get_stats/returns/properties/object_count"]},
"group#dc2dca68374d8aac4b7010a70378c88e0533e768ea8d4ed69a4e7ac1910cc8af":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"structural_metadata","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"dc2dca68374d8aac4b7010a70378c88e0533e768ea8d4ed69a4e7ac1910cc8af","st":[8,980,3],"unstructured":"no","targets":["method_result:get_stats#/methods/get_stats/returns/properties/present_count"]},
"group#498a1b3bb95f50a11e1b0e1d1f0052fc10360e9b14afd3dcf540616cf0e1eb4e":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"498a1b3bb95f50a11e1b0e1d1f0052fc10360e9b14afd3dcf540616cf0e1eb4e","st":[62,930,3],"unstructured":"no","targets":["method_result:get_stats#/methods/get_stats/returns/properties/state_bytes"]},
"group#855b58dc72b78a9d440d324f48e9d04e989d04224e4a2d28e9782e818c6c54eb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"structural_metadata","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"855b58dc72b78a9d440d324f48e9d04e989d04224e4a2d28e9782e818c6c54eb","st":[8,980,3],"unstructured":"no","targets":["method_result:get_stats#/methods/get_stats/returns/properties/unobserved_count"]},
"group#ed954bb9387bcfed89f8c20acb648a3b3ee155da2b59df2271b825b960d30dac":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"ed954bb9387bcfed89f8c20acb648a3b3ee155da2b59df2271b825b960d30dac","st":[8,960,3],"unstructured":"no","targets":["method_result:get_stats#/methods/get_stats/returns/properties/withheld_count"]},
"group#4badd2b4902b47bd2b52fbfefbeec162f16dd49accdad596b29853b553af81a1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"code_schema","ip":[30,970],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4badd2b4902b47bd2b52fbfefbeec162f16dd49accdad596b29853b553af81a1","st":[65,1000,2],"unstructured":"no","targets":["method_input:list_objects#/methods/list_objects/args"]},
"group#1e771a1b3cc7157427cee17126dc0077f61430ab49e8471b9e0c0dc28cd52ab4":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"code_schema","ip":[20,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1e771a1b3cc7157427cee17126dc0077f61430ab49e8471b9e0c0dc28cd52ab4","st":[58,1000,2],"unstructured":"no","targets":["method_input:list_objects#/methods/list_objects/args/additionalProperties"]},
"group#dc7e08117d0b331b3cf35542d15059d808dd1fb6f689f692a6035f973db4e4ff":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"structural_metadata","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dc7e08117d0b331b3cf35542d15059d808dd1fb6f689f692a6035f973db4e4ff","st":[3,750,3],"unstructured":"unresolved","targets":["method_input:list_objects#/methods/list_objects/args/properties/plugin_ids"]},
"group#6e8c180fec43c7f43074b682be7cd515f7f566eeecc47fd2c6b4c05b1b1987b7":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"structural_metadata","ip":[30,980],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6e8c180fec43c7f43074b682be7cd515f7f566eeecc47fd2c6b4c05b1b1987b7","st":[57,880,3],"unstructured":"yes","targets":["method_input:list_objects#/methods/list_objects/args/properties/plugin_ids/items"]},
"group#7a9611ae079eead3e58a25d056c56225e39ef7a8580a357643410f89c3ec7277":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"code_schema","ip":[20,980],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7a9611ae079eead3e58a25d056c56225e39ef7a8580a357643410f89c3ec7277","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:list_objects#/methods/list_objects/returns"]},
"group#fa312e6c20c5fcc6dfb19ccffdd8d866685124bf25570113a02242c76fb158b3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"structural_metadata","ip":[20,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fa312e6c20c5fcc6dfb19ccffdd8d866685124bf25570113a02242c76fb158b3","st":[59,570,3],"unstructured":"unresolved","targets":["method_result:list_objects#/methods/list_objects/returns/properties/binding"]},
"group#223d610ecc83ff91681f3b0f9c83de6c280f4f9b56d56130d276809f6a309213":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"code_schema","ip":[30,970],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"223d610ecc83ff91681f3b0f9c83de6c280f4f9b56d56130d276809f6a309213","st":[3,990,3],"unstructured":"yes","targets":["method_result:list_objects#/methods/list_objects/returns/properties/objects"]},
"group#f95c0b2322eef772bd389f8666f656501f74a5fe10e0bf3959cd36ec6f34e3ec":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"code_schema","ip":[20,980],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f95c0b2322eef772bd389f8666f656501f74a5fe10e0bf3959cd36ec6f34e3ec","st":[59,1000,2],"unstructured":"yes","targets":["method_result:list_objects#/methods/list_objects/returns/properties/objects/items"]},
"group#6322530054d67780de8cb1f75e505a1a656c8e42011692f7ee03db4e52618a7a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"code_schema","ip":[30,980],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6322530054d67780de8cb1f75e505a1a656c8e42011692f7ee03db4e52618a7a","st":[65,1000,2],"unstructured":"yes","targets":["method_input:query#/methods/query/args"]},
"group#e3c8a0f39eee9dd558b8cac197a36d1f9d29e39a61a94ec3de984fbf5dbb0c6b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"code_schema","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e3c8a0f39eee9dd558b8cac197a36d1f9d29e39a61a94ec3de984fbf5dbb0c6b","st":[58,1000,2],"unstructured":"no","targets":["method_input:query#/methods/query/args/additionalProperties"]},
"group#e90075e3b0febb4a72220e2547310d4d26710c6acb834b4355331905954d4f9f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"code_schema","ip":[30,980],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e90075e3b0febb4a72220e2547310d4d26710c6acb834b4355331905954d4f9f","st":[59,1000,2],"unstructured":"unresolved","targets":["method_input:query#/methods/query/args/properties/exposure/anyOf/0"]},
"group#6b7047409d6c2b5d28e869339aeba9156c917f20754ed9606c9517b3b69f885d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"code_schema","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6b7047409d6c2b5d28e869339aeba9156c917f20754ed9606c9517b3b69f885d","st":[40,1000,2],"unstructured":"no","targets":["method_input:query#/methods/query/args/properties/exposure/anyOf/1"]},
"group#ac02ffc2a31343650489b41d03c52da5cae362e32e5515d113926b0f60309b05":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"code_schema","ip":[20,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ac02ffc2a31343650489b41d03c52da5cae362e32e5515d113926b0f60309b05","st":[3,700,3],"unstructured":"unresolved","targets":["method_input:query#/methods/query/args/properties/plugin_ids"]},
"group#290642dba5483757a30ca9793e4786e176c29a7ce2bd68b5651855e1fd0bf3cb":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"structural_metadata","ip":[20,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"290642dba5483757a30ca9793e4786e176c29a7ce2bd68b5651855e1fd0bf3cb","st":[57,810,3],"unstructured":"yes","targets":["method_input:query#/methods/query/args/properties/plugin_ids/items"]},
"group#919f24e93be4278f175711be48367cf20036f3d0957264536985e400258e12ee":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"code_schema","ip":[30,970],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"919f24e93be4278f175711be48367cf20036f3d0957264536985e400258e12ee","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:query#/methods/query/returns"]},
"group#c8646a53b2d9404fbe793b3640b80bb5d58fa0aa23a7d33a37b12c0d4472844a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"code_schema","ip":[20,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c8646a53b2d9404fbe793b3640b80bb5d58fa0aa23a7d33a37b12c0d4472844a","st":[59,720,3],"unstructured":"unresolved","targets":["method_result:query#/methods/query/returns/properties/binding"]},
"group#14a35cadb387f7e801aa90bebc418d98abd9cfb0d1ff8e9f1758cca83aca52c9":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_2cce6fbde62d2997efd282ad_structured-v3_0","chunk_sha256":"48dedab0ea5bbdb7da3531c487fadd72be6645371be888bd8c68471477cd42b6","source_sha256":"4f9e277a177adbcca9527612ce450a33dc6096773fa229d413d801d196c61985","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_assessment-results_schema.json","version_id":"ver_2cce6fbde62d2997efd282ad"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":490,"context":"code_schema"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"14a35cadb387f7e801aa90bebc418d98abd9cfb0d1ff8e9f1758cca83aca52c9","st":[3,1000,3],"unstructured":"yes","targets":["method_result:query#/methods/query/returns/properties/results"]},
"group#baf1a7a8a07b5168b86c78555ba05fc0d24eb237137067e57a6b3e1fbe4cda25":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"code_schema","ip":[30,970],"pii":[140,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"baf1a7a8a07b5168b86c78555ba05fc0d24eb237137067e57a6b3e1fbe4cda25","st":[59,1000,2],"unstructured":"yes","targets":["method_result:query#/methods/query/returns/properties/results/items"]}
}"####,
    }
}
// End source-owned Jev field context.
