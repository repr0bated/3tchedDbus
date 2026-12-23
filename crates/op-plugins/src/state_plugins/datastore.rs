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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"structural_metadata","ip":[20,980],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2df8e8d64780ebf8d3b5327cbfbfa343425b1387bbca892f2fb1285f3059a4c1","unstructured":"yes"} */ pub plugin_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"structural_metadata","ip":[40,960],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"cb2bdf02c5ddd4dedf39d2e1a52641926a2ae00debf20fb33660f03b65456c60","unstructured":"yes"} */ pub object_path: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"structural_metadata","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"d657858532ae89e29e7435438883a27c86edcd9049af9a7c57de9620d00d42f9","unstructured":"yes"} */ pub schema_hash: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"structural_metadata","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1d8838a5b9a9e2a92c8e6fea063f5778f92f37f046ea6a499fd25b80958785e9","unstructured":"unresolved"} */ pub exposure: PublicObjectExposure,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"structural_metadata","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"559ca414d54c3d5be4ed02bcf3b9d54c1be5e0f0a6d4e38f2d0bb10ce5f37a56","unstructured":"no"} */ pub state_bytes: u64,
}

/// Schema-owned dynamic content inside a typed, generation-bound envelope.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct DataStoreObject {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"structural_metadata","ip":[20,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"083625a65c2fbe82fbf0f4bfe4596dbab042ccae176d1961212c86f9eabd3e9d","unstructured":"unresolved"} */ pub reference: DataStoreObjectRef,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_2cce6fbde62d2997efd282ad_structured-v3_6","chunk_sha256":"0dcbb4154ea89794a22ce4a67582fb873922a3fcfa92d04a37fb97e8a43aa4a0","source_sha256":"4f9e277a177adbcca9527612ce450a33dc6096773fa229d413d801d196c61985","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_assessment-results_schema.json","version_id":"ver_2cce6fbde62d2997efd282ad"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":990,"context":"code_schema"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"ea75c4956c23e43004e06e8ba20226aff97ea24c68225a8ebeeadc140dcb2b25","unstructured":"yes"} */ /// Structurally exact JSON parsed from the manifest-pinned sealed plugin
    /// schema. `reference.schema_hash` binds it to the original sealed bytes.
    pub schema: serde_json::Value,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"arbitrary_content","ip":[170,830],"pii":[570,560]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"10793c0df8809f01b077952bd1311fd4c0f1eafa9b6096598f326ee5216cd8e3","unstructured":"yes"} */ /// Policy-filtered committed state. `None` is explained by `exposure`.
    pub state: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SnapshotBinding {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"structural_metadata","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5775e40dfb3ccc8c4cc6bf158e4830e82824a5822c5f79d540084ee74a60c2a1","unstructured":"no"} */ pub generation: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"structural_metadata","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"c237859b405ed9c09ef3005a89688bd3ea7d1eed835fb06544e6260ed2f7d97f","unstructured":"yes"} */ pub catalog_hash: String,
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":180,"context":"identity_access","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c70f9fa55d2087f6842feb772dea85c002d984d1105b790245f5ec3c3d87f476","unstructured":"no"} */ /// Optional exact exposure class; no arbitrary query language is accepted.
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
"group#2df8e8d64780ebf8d3b5327cbfbfa343425b1387bbca892f2fb1285f3059a4c1":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"structural_metadata","ip":[20,980],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2df8e8d64780ebf8d3b5327cbfbfa343425b1387bbca892f2fb1285f3059a4c1","unstructured":"yes","targets":["method_result:export#/methods/export/returns/$defs/DataStoreObjectRef/properties/plugin_id","method_result:get_object#/methods/get_object/returns/$defs/DataStoreObjectRef/properties/plugin_id","method_result:list_objects#/methods/list_objects/returns/$defs/DataStoreObjectRef/properties/plugin_id","method_result:query#/methods/query/returns/$defs/DataStoreObjectRef/properties/plugin_id"]},
"group#cb2bdf02c5ddd4dedf39d2e1a52641926a2ae00debf20fb33660f03b65456c60":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"structural_metadata","ip":[40,960],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"cb2bdf02c5ddd4dedf39d2e1a52641926a2ae00debf20fb33660f03b65456c60","unstructured":"yes","targets":["method_result:export#/methods/export/returns/$defs/DataStoreObjectRef/properties/object_path","method_result:get_object#/methods/get_object/returns/$defs/DataStoreObjectRef/properties/object_path","method_result:list_objects#/methods/list_objects/returns/$defs/DataStoreObjectRef/properties/object_path","method_result:query#/methods/query/returns/$defs/DataStoreObjectRef/properties/object_path"]},
"group#d657858532ae89e29e7435438883a27c86edcd9049af9a7c57de9620d00d42f9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"structural_metadata","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"d657858532ae89e29e7435438883a27c86edcd9049af9a7c57de9620d00d42f9","unstructured":"yes","targets":["method_result:export#/methods/export/returns/$defs/DataStoreObjectRef/properties/schema_hash","method_result:get_object#/methods/get_object/returns/$defs/DataStoreObjectRef/properties/schema_hash","method_result:list_objects#/methods/list_objects/returns/$defs/DataStoreObjectRef/properties/schema_hash","method_result:query#/methods/query/returns/$defs/DataStoreObjectRef/properties/schema_hash"]},
"group#1d8838a5b9a9e2a92c8e6fea063f5778f92f37f046ea6a499fd25b80958785e9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"structural_metadata","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1d8838a5b9a9e2a92c8e6fea063f5778f92f37f046ea6a499fd25b80958785e9","unstructured":"unresolved","targets":["method_result:export#/methods/export/returns/$defs/DataStoreObjectRef/properties/exposure","method_result:get_object#/methods/get_object/returns/$defs/DataStoreObjectRef/properties/exposure","method_result:list_objects#/methods/list_objects/returns/$defs/DataStoreObjectRef/properties/exposure","method_result:query#/methods/query/returns/$defs/DataStoreObjectRef/properties/exposure"]},
"group#559ca414d54c3d5be4ed02bcf3b9d54c1be5e0f0a6d4e38f2d0bb10ce5f37a56":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"structural_metadata","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"559ca414d54c3d5be4ed02bcf3b9d54c1be5e0f0a6d4e38f2d0bb10ce5f37a56","unstructured":"no","targets":["method_result:export#/methods/export/returns/$defs/DataStoreObjectRef/properties/state_bytes","method_result:get_object#/methods/get_object/returns/$defs/DataStoreObjectRef/properties/state_bytes","method_result:list_objects#/methods/list_objects/returns/$defs/DataStoreObjectRef/properties/state_bytes","method_result:query#/methods/query/returns/$defs/DataStoreObjectRef/properties/state_bytes"]},
"group#083625a65c2fbe82fbf0f4bfe4596dbab042ccae176d1961212c86f9eabd3e9d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"structural_metadata","ip":[20,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"083625a65c2fbe82fbf0f4bfe4596dbab042ccae176d1961212c86f9eabd3e9d","unstructured":"unresolved","targets":["method_result:export#/methods/export/returns/$defs/DataStoreObject/properties/reference","method_result:get_object#/methods/get_object/returns/$defs/DataStoreObject/properties/reference","method_result:query#/methods/query/returns/$defs/DataStoreObject/properties/reference"]},
"group#ea75c4956c23e43004e06e8ba20226aff97ea24c68225a8ebeeadc140dcb2b25":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_2cce6fbde62d2997efd282ad_structured-v3_6","chunk_sha256":"0dcbb4154ea89794a22ce4a67582fb873922a3fcfa92d04a37fb97e8a43aa4a0","source_sha256":"4f9e277a177adbcca9527612ce450a33dc6096773fa229d413d801d196c61985","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_assessment-results_schema.json","version_id":"ver_2cce6fbde62d2997efd282ad"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":990,"context":"code_schema"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"ea75c4956c23e43004e06e8ba20226aff97ea24c68225a8ebeeadc140dcb2b25","unstructured":"yes","targets":["method_result:export#/methods/export/returns/$defs/DataStoreObject/properties/schema","method_result:get_object#/methods/get_object/returns/$defs/DataStoreObject/properties/schema","method_result:query#/methods/query/returns/$defs/DataStoreObject/properties/schema"]},
"group#10793c0df8809f01b077952bd1311fd4c0f1eafa9b6096598f326ee5216cd8e3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"arbitrary_content","ip":[170,830],"pii":[570,560]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"10793c0df8809f01b077952bd1311fd4c0f1eafa9b6096598f326ee5216cd8e3","unstructured":"yes","targets":["method_result:export#/methods/export/returns/$defs/DataStoreObject/properties/state","method_result:get_object#/methods/get_object/returns/$defs/DataStoreObject/properties/state","method_result:query#/methods/query/returns/$defs/DataStoreObject/properties/state"]},
"group#5775e40dfb3ccc8c4cc6bf158e4830e82824a5822c5f79d540084ee74a60c2a1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"structural_metadata","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5775e40dfb3ccc8c4cc6bf158e4830e82824a5822c5f79d540084ee74a60c2a1","unstructured":"no","targets":["method_result:export#/methods/export/returns/$defs/SnapshotBinding/properties/generation","method_result:get_object#/methods/get_object/returns/$defs/SnapshotBinding/properties/generation","method_result:get_stats#/methods/get_stats/returns/$defs/SnapshotBinding/properties/generation","method_result:list_objects#/methods/list_objects/returns/$defs/SnapshotBinding/properties/generation","method_result:query#/methods/query/returns/$defs/SnapshotBinding/properties/generation"]},
"group#c237859b405ed9c09ef3005a89688bd3ea7d1eed835fb06544e6260ed2f7d97f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"structural_metadata","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"c237859b405ed9c09ef3005a89688bd3ea7d1eed835fb06544e6260ed2f7d97f","unstructured":"yes","targets":["method_result:export#/methods/export/returns/$defs/SnapshotBinding/properties/catalog_hash","method_result:get_object#/methods/get_object/returns/$defs/SnapshotBinding/properties/catalog_hash","method_result:get_stats#/methods/get_stats/returns/$defs/SnapshotBinding/properties/catalog_hash","method_result:list_objects#/methods/list_objects/returns/$defs/SnapshotBinding/properties/catalog_hash","method_result:query#/methods/query/returns/$defs/SnapshotBinding/properties/catalog_hash"]},
"group#c70f9fa55d2087f6842feb772dea85c002d984d1105b790245f5ec3c3d87f476":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":180,"context":"identity_access","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c70f9fa55d2087f6842feb772dea85c002d984d1105b790245f5ec3c3d87f476","unstructured":"no","targets":["method_input:query#/methods/query/args/properties/exposure"]},
"group#342b06639f2090f7bd5f569f6c31a63d8ef4ad8839135d43278dc656e50bc0d5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"structural_metadata","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"342b06639f2090f7bd5f569f6c31a63d8ef4ad8839135d43278dc656e50bc0d5","unstructured":"yes","targets":["state#/fields/catalog_hash"]},
"group#e87ba6bf54c40c196e5e3a57f79997aa0b82f71609e6f0f8ef2a032d463d0108":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"structural_metadata","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e87ba6bf54c40c196e5e3a57f79997aa0b82f71609e6f0f8ef2a032d463d0108","unstructured":"no","targets":["state#/fields/generation"]},
"group#8c04ab01bfc261bea44815f2bcd8a526f36cc70dfdbd6f0af442d9dc4d044c43":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"structural_metadata","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"8c04ab01bfc261bea44815f2bcd8a526f36cc70dfdbd6f0af442d9dc4d044c43","unstructured":"no","targets":["state#/fields/object_count"]},
"group#fbc18907e9725d12358e4dc5787580970edf2b66b92d9c1adec8afbb75ab5653":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_5110e9346585a29f0d050ece_structured-v3_1","chunk_sha256":"f1572e54bf9256b9751631bb036058f9d861982f9e035412022fa0615cc51cee","source_sha256":"99350de5e6f86864691ff87091a5ef07c0698abc1f5511e026a83c2a1f56b36e","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/docs/reference/third-party-result-schema-IBM-SCC.md","version_id":"ver_5110e9346585a29f0d050ece"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":780,"context":"structural_metadata"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"fbc18907e9725d12358e4dc5787580970edf2b66b92d9c1adec8afbb75ab5653","unstructured":"yes","targets":["state#/fields/objects"]},
"group#db6f7f7181a3d5ed465b63d4d227a98a8eec89344d55ddbf9ec9af7ac118ae5d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"structural_metadata","ip":[10,990],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"db6f7f7181a3d5ed465b63d4d227a98a8eec89344d55ddbf9ec9af7ac118ae5d","unstructured":"yes","targets":["state#/fields/objects/field_type/array"]},
"group#62903fc20aaa44aba1d0d25952785d76dc5d2be4a538544bfcc272882db32fd0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"structural_metadata","ip":[20,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"62903fc20aaa44aba1d0d25952785d76dc5d2be4a538544bfcc272882db32fd0","unstructured":"unresolved","targets":["state#/fields/objects/field_type/array/object/exposure"]},
"group#b2f1848913e695320a28521a31e194d9ee98358d615c087281224ee78b94a9cf":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"structural_metadata","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b2f1848913e695320a28521a31e194d9ee98358d615c087281224ee78b94a9cf","unstructured":"unresolved","targets":["state#/fields/objects/field_type/array/object/exposure/field_type/one_of/0"]},
"group#f0f8eb6dae594d2fb962ba0d4fa3366b888ea717b1dac08bcf01c47cb9989316":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"structural_metadata","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f0f8eb6dae594d2fb962ba0d4fa3366b888ea717b1dac08bcf01c47cb9989316","unstructured":"unresolved","targets":["state#/fields/objects/field_type/array/object/exposure/field_type/one_of/1"]},
"group#ba8dbbae8ac49ccc74a3fc812228f2d1b47fcb02df5716bfc5cebb25e0278d9f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"structural_metadata","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ba8dbbae8ac49ccc74a3fc812228f2d1b47fcb02df5716bfc5cebb25e0278d9f","unstructured":"unresolved","targets":["state#/fields/objects/field_type/array/object/exposure/field_type/one_of/2"]},
"group#55cf4928ff0ccdf07acf39e9af141025f1ff52b5bc04b3254bc4abe70c994666":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"structural_metadata","ip":[20,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"55cf4928ff0ccdf07acf39e9af141025f1ff52b5bc04b3254bc4abe70c994666","unstructured":"yes","targets":["state#/fields/objects/field_type/array/object/object_path"]},
"group#898031d8627cca5f8037e1221d3604c4854e163fac6b6295eb37dd2bf9082baf":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"structural_metadata","ip":[20,990],"pii":[30,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"898031d8627cca5f8037e1221d3604c4854e163fac6b6295eb37dd2bf9082baf","unstructured":"yes","targets":["state#/fields/objects/field_type/array/object/plugin_id"]},
"group#3b7e3a8fa5af2d761376c9d11648bccce90af1216450bb8f6d39db6742770654":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"structural_metadata","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"3b7e3a8fa5af2d761376c9d11648bccce90af1216450bb8f6d39db6742770654","unstructured":"yes","targets":["state#/fields/objects/field_type/array/object/schema_hash"]},
"group#96bc129a0ac25f1511fc93585637997bbd4907c00e87ea41bcd00d2a7aadaaf1":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"structural_metadata","ip":[0,1000],"pii":[20,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"96bc129a0ac25f1511fc93585637997bbd4907c00e87ea41bcd00d2a7aadaaf1","unstructured":"no","targets":["state#/fields/objects/field_type/array/object/state_bytes"]},
"group#bc6d199be544a77a0a003f2a6b3ef370a0c064b87b0d7a7c360dfb716739cdfa":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"structural_metadata","ip":[0,1000],"pii":[10,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"bc6d199be544a77a0a003f2a6b3ef370a0c064b87b0d7a7c360dfb716739cdfa","unstructured":"no","targets":["state#/fields/present_count"]},
"group#09795a5c59fffdc9062e36cbc0912bf5e1d6ab7639c024c9eba320a0939cf62c":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"structural_metadata","ip":[0,1000],"pii":[10,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"09795a5c59fffdc9062e36cbc0912bf5e1d6ab7639c024c9eba320a0939cf62c","unstructured":"no","targets":["state#/fields/state_bytes"]},
"group#68e2039ba7e14c69f33d27c92b6e9ce1bf7fe788c430fa4e35935c0ce94db685":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"structural_metadata","ip":[0,1000],"pii":[10,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"68e2039ba7e14c69f33d27c92b6e9ce1bf7fe788c430fa4e35935c0ce94db685","unstructured":"no","targets":["state#/fields/unobserved_count"]},
"group#a7f232d41c4cdb1ff8f7c237d6a28c6dad7cfe8b5f5a74684a840ab50bd30d28":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"structural_metadata","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"a7f232d41c4cdb1ff8f7c237d6a28c6dad7cfe8b5f5a74684a840ab50bd30d28","unstructured":"no","targets":["state#/fields/withheld_count"]},
"group#e6985a9bdbb178ad24d20ab33be2db9ea525383147345e11cbf8e3ffd433208b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"structural_metadata","ip":[30,970],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e6985a9bdbb178ad24d20ab33be2db9ea525383147345e11cbf8e3ffd433208b","unstructured":"unresolved","targets":["method_input:export#/methods/export/args"]},
"group#8f75526f033ef969ba90bd1e9ae9f9cdc0cb43973c40849ab7a90648b340c227":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"code_schema","ip":[20,980],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8f75526f033ef969ba90bd1e9ae9f9cdc0cb43973c40849ab7a90648b340c227","unstructured":"no","targets":["method_input:export#/methods/export/args/additionalProperties"]},
"group#81ea5b5e10e2aaf757f1bcac788e0e91b7457af518a7aa11a9107887d54ccf9f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"structural_metadata","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"81ea5b5e10e2aaf757f1bcac788e0e91b7457af518a7aa11a9107887d54ccf9f","unstructured":"yes","targets":["method_input:export#/methods/export/args/properties/plugin_ids"]},
"group#16d8a7ad10c828d92051d327d5a25d7fdecb5f01cba0c06eab5cf4634e456651":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"structural_metadata","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"16d8a7ad10c828d92051d327d5a25d7fdecb5f01cba0c06eab5cf4634e456651","unstructured":"yes","targets":["method_input:export#/methods/export/args/properties/plugin_ids/items"]},
"group#8abc49534ccade1fe14802ca272556d711fa410320e9434d252910bb2136161b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"structural_metadata","ip":[20,980],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8abc49534ccade1fe14802ca272556d711fa410320e9434d252910bb2136161b","unstructured":"yes","targets":["method_result:export#/methods/export/returns"]},
"group#5f5d79173694303b79f5ef8c88425a9573de46a52f6a5868c9b6dc09e43da0eb":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_2cce6fbde62d2997efd282ad_structured-v3_0","chunk_sha256":"48dedab0ea5bbdb7da3531c487fadd72be6645371be888bd8c68471477cd42b6","source_sha256":"4f9e277a177adbcca9527612ce450a33dc6096773fa229d413d801d196c61985","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_assessment-results_schema.json","version_id":"ver_2cce6fbde62d2997efd282ad"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":390,"context":"code_schema"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"5f5d79173694303b79f5ef8c88425a9573de46a52f6a5868c9b6dc09e43da0eb","unstructured":"yes","targets":["method_result:export#/methods/export/returns/$defs/DataStoreObject","method_result:get_object#/methods/get_object/returns/$defs/DataStoreObject","method_result:query#/methods/query/returns/$defs/DataStoreObject"]},
"group#ebb893009db91e775c32fd6182e865f9c81e5553d0f9731aea94a2005ad6f48f":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"code_schema","ip":[20,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"ebb893009db91e775c32fd6182e865f9c81e5553d0f9731aea94a2005ad6f48f","unstructured":"yes","targets":["method_result:export#/methods/export/returns/$defs/DataStoreObjectRef","method_result:get_object#/methods/get_object/returns/$defs/DataStoreObjectRef","method_result:list_objects#/methods/list_objects/returns/$defs/DataStoreObjectRef","method_result:query#/methods/query/returns/$defs/DataStoreObjectRef"]},
"group#6c87920156f165b92c61560c7525703b9ff75143efd696e7102b39b46fe35e77":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"code_schema","ip":[20,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6c87920156f165b92c61560c7525703b9ff75143efd696e7102b39b46fe35e77","unstructured":"yes","targets":["method_input:query#/methods/query/args/$defs/PublicObjectExposure","method_result:export#/methods/export/returns/$defs/PublicObjectExposure","method_result:get_object#/methods/get_object/returns/$defs/PublicObjectExposure","method_result:list_objects#/methods/list_objects/returns/$defs/PublicObjectExposure","method_result:query#/methods/query/returns/$defs/PublicObjectExposure"]},
"group#83389b01826a142af2b9f07b313b0d624edb46256e5125f015d51d740f4eb9df":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"structural_metadata","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"83389b01826a142af2b9f07b313b0d624edb46256e5125f015d51d740f4eb9df","unstructured":"yes","targets":["method_input:query#/methods/query/args/$defs/PublicObjectExposure/oneOf/0","method_result:export#/methods/export/returns/$defs/PublicObjectExposure/oneOf/0","method_result:get_object#/methods/get_object/returns/$defs/PublicObjectExposure/oneOf/0","method_result:list_objects#/methods/list_objects/returns/$defs/PublicObjectExposure/oneOf/0","method_result:query#/methods/query/returns/$defs/PublicObjectExposure/oneOf/0"]},
"group#25dede66d1520069a420994f3be6e0fcb393141237dcb895af48edd22a9ee6c9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"structural_metadata","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"25dede66d1520069a420994f3be6e0fcb393141237dcb895af48edd22a9ee6c9","unstructured":"yes","targets":["method_input:query#/methods/query/args/$defs/PublicObjectExposure/oneOf/1","method_result:export#/methods/export/returns/$defs/PublicObjectExposure/oneOf/1","method_result:get_object#/methods/get_object/returns/$defs/PublicObjectExposure/oneOf/1","method_result:list_objects#/methods/list_objects/returns/$defs/PublicObjectExposure/oneOf/1","method_result:query#/methods/query/returns/$defs/PublicObjectExposure/oneOf/1"]},
"group#469b34723f063164ee3a395b2dad16ee8fc6eb9ef30b3a86c6f5dfdd79cdf274":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"structural_metadata","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"469b34723f063164ee3a395b2dad16ee8fc6eb9ef30b3a86c6f5dfdd79cdf274","unstructured":"yes","targets":["method_input:query#/methods/query/args/$defs/PublicObjectExposure/oneOf/2","method_result:export#/methods/export/returns/$defs/PublicObjectExposure/oneOf/2","method_result:get_object#/methods/get_object/returns/$defs/PublicObjectExposure/oneOf/2","method_result:list_objects#/methods/list_objects/returns/$defs/PublicObjectExposure/oneOf/2","method_result:query#/methods/query/returns/$defs/PublicObjectExposure/oneOf/2"]},
"group#d17995e4d44298b41bb0109c0b54ba7bbaea7094a9a13e1df3c06038965dc052":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"structural_metadata","ip":[20,980],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d17995e4d44298b41bb0109c0b54ba7bbaea7094a9a13e1df3c06038965dc052","unstructured":"yes","targets":["method_result:export#/methods/export/returns/$defs/SnapshotBinding","method_result:get_object#/methods/get_object/returns/$defs/SnapshotBinding","method_result:get_stats#/methods/get_stats/returns/$defs/SnapshotBinding","method_result:list_objects#/methods/list_objects/returns/$defs/SnapshotBinding","method_result:query#/methods/query/returns/$defs/SnapshotBinding"]},
"group#032cb4c018d961f7fec4f7d3cb59b068011efb9f22827b516e6643a8a67d7ffa":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"structural_metadata","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"032cb4c018d961f7fec4f7d3cb59b068011efb9f22827b516e6643a8a67d7ffa","unstructured":"unresolved","targets":["method_result:export#/methods/export/returns/properties/binding"]},
"group#39142964eee4fb3996e67666c328d1157423fb067894b249fcb827af83c3cffd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"structural_metadata","ip":[20,980],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"39142964eee4fb3996e67666c328d1157423fb067894b249fcb827af83c3cffd","unstructured":"yes","targets":["method_result:export#/methods/export/returns/properties/objects"]},
"group#da9d8edd0130c5a4ff2136926a2ea1974cbd8be505a0d09533b7821b2781c0b7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"structural_metadata","ip":[30,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"da9d8edd0130c5a4ff2136926a2ea1974cbd8be505a0d09533b7821b2781c0b7","unstructured":"yes","targets":["method_result:export#/methods/export/returns/properties/objects/items"]},
"group#bd343b4b3743f2ae7346eaf7af7e364e01f0345ba5299716482494644cdda9bb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"structural_metadata","ip":[20,980],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"bd343b4b3743f2ae7346eaf7af7e364e01f0345ba5299716482494644cdda9bb","unstructured":"unresolved","targets":["method_input:get_object#/methods/get_object/args"]},
"group#d84fefdc73301c06d36a929825b09eabd2ba7fd1446e9241df9caa5e5156ab11":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"code_schema","ip":[30,980],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d84fefdc73301c06d36a929825b09eabd2ba7fd1446e9241df9caa5e5156ab11","unstructured":"no","targets":["method_input:get_object#/methods/get_object/args/additionalProperties"]},
"group#5baef6e45599d803a22907d7023ceef3542d12e69144f5258a8a53e0eeb4f57f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"structural_metadata","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5baef6e45599d803a22907d7023ceef3542d12e69144f5258a8a53e0eeb4f57f","unstructured":"yes","targets":["method_input:get_object#/methods/get_object/args/properties/plugin_id"]},
"group#f3806f184d4f4128f88606f7f09830d01a2fbf0dc90200031ca1575c3373c42a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"code_schema","ip":[40,970],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f3806f184d4f4128f88606f7f09830d01a2fbf0dc90200031ca1575c3373c42a","unstructured":"yes","targets":["method_result:get_object#/methods/get_object/returns"]},
"group#1d5a7fd0d12af7b0cd45b78a734802f7bb58a477e441c16d877f8d2963c0c510":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"structural_metadata","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1d5a7fd0d12af7b0cd45b78a734802f7bb58a477e441c16d877f8d2963c0c510","unstructured":"unresolved","targets":["method_result:get_object#/methods/get_object/returns/properties/binding"]},
"group#f1141c22e5c08347cf4dc90e6debf20037c22e3b63bf87ac394a4d8f7f8ebc0d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"structural_metadata","ip":[50,960],"pii":[250,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f1141c22e5c08347cf4dc90e6debf20037c22e3b63bf87ac394a4d8f7f8ebc0d","unstructured":"yes","targets":["method_result:get_object#/methods/get_object/returns/properties/object"]},
"group#a4f9cf1514566ab2065c00a5658c3189d05192b8750d8ca2daa447ed6a6cacca":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"code_schema","ip":[20,980],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a4f9cf1514566ab2065c00a5658c3189d05192b8750d8ca2daa447ed6a6cacca","unstructured":"no","targets":["method_input:get_stats#/methods/get_stats/args"]},
"group#4617a41d4bf9b98f8265b821e9b13c5178431e1950995ee00f16cfbbe9cb7985":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"code_schema","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4617a41d4bf9b98f8265b821e9b13c5178431e1950995ee00f16cfbbe9cb7985","unstructured":"no","targets":["method_input:get_stats#/methods/get_stats/args/additionalProperties"]},
"group#bcb63955901a32911e964f1886bf6dc840c8db80f0d881dadcb4e856a73d8e69":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"code_schema","ip":[20,980],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"bcb63955901a32911e964f1886bf6dc840c8db80f0d881dadcb4e856a73d8e69","unstructured":"yes","targets":["method_result:get_stats#/methods/get_stats/returns"]},
"group#678bc47541cf66971aa6ca5cced7964eba43010ffd0992231eb6a846a7b1525a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"structural_metadata","ip":[20,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"678bc47541cf66971aa6ca5cced7964eba43010ffd0992231eb6a846a7b1525a","unstructured":"unresolved","targets":["method_result:get_stats#/methods/get_stats/returns/properties/binding"]},
"group#d74d1ed9410b7b8b56ae54697bf4d32863eadcf0127c40e1373da161e8368cf9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"d74d1ed9410b7b8b56ae54697bf4d32863eadcf0127c40e1373da161e8368cf9","unstructured":"no","targets":["method_result:get_stats#/methods/get_stats/returns/properties/object_count"]},
"group#b64b2f34f9a10469d1bb7dfed1cbc423922bfc17fe12c56100f07e8eefc50184":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"structural_metadata","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"b64b2f34f9a10469d1bb7dfed1cbc423922bfc17fe12c56100f07e8eefc50184","unstructured":"no","targets":["method_result:get_stats#/methods/get_stats/returns/properties/present_count"]},
"group#6196bfa32bebc0dd84de8f62da8098d8180fa89c6c5958629746bcf5cc1e6527":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"6196bfa32bebc0dd84de8f62da8098d8180fa89c6c5958629746bcf5cc1e6527","unstructured":"no","targets":["method_result:get_stats#/methods/get_stats/returns/properties/state_bytes"]},
"group#87adfcd22c06545e6c283ee1570a43c9ceb381b5e5f321c2dbaf326d641b26da":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"structural_metadata","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"87adfcd22c06545e6c283ee1570a43c9ceb381b5e5f321c2dbaf326d641b26da","unstructured":"no","targets":["method_result:get_stats#/methods/get_stats/returns/properties/unobserved_count"]},
"group#5c8a07a829e8e55c3160a33993e15ff0779e2b84d2613933629482532e9d2902":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"5c8a07a829e8e55c3160a33993e15ff0779e2b84d2613933629482532e9d2902","unstructured":"no","targets":["method_result:get_stats#/methods/get_stats/returns/properties/withheld_count"]},
"group#52c093bbac3f94f4a2aca54f7a6e2e39a4df5f3d3afe822ba20141c08727a362":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"code_schema","ip":[30,970],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"52c093bbac3f94f4a2aca54f7a6e2e39a4df5f3d3afe822ba20141c08727a362","unstructured":"no","targets":["method_input:list_objects#/methods/list_objects/args"]},
"group#842533a63beecd715ce175593f8c7b89948bdca59ee8a9b8c08b7e34dc0e4dc5":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"code_schema","ip":[20,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"842533a63beecd715ce175593f8c7b89948bdca59ee8a9b8c08b7e34dc0e4dc5","unstructured":"no","targets":["method_input:list_objects#/methods/list_objects/args/additionalProperties"]},
"group#f9478dcbbdcf329443fbd2d5ab8794cf9a0480b87271b66249393feb61bb1e0f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"structural_metadata","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f9478dcbbdcf329443fbd2d5ab8794cf9a0480b87271b66249393feb61bb1e0f","unstructured":"unresolved","targets":["method_input:list_objects#/methods/list_objects/args/properties/plugin_ids"]},
"group#21f94c2b0622357cd72e30b0fe94ed94c176ba8ad0f333b733b65dff1a458dbf":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"structural_metadata","ip":[30,980],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"21f94c2b0622357cd72e30b0fe94ed94c176ba8ad0f333b733b65dff1a458dbf","unstructured":"yes","targets":["method_input:list_objects#/methods/list_objects/args/properties/plugin_ids/items"]},
"group#14ebe28715a41c5562d1d9efc8de83445eea426a4dc58ac0997a9048b1e056e5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"code_schema","ip":[20,980],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"14ebe28715a41c5562d1d9efc8de83445eea426a4dc58ac0997a9048b1e056e5","unstructured":"unresolved","targets":["method_result:list_objects#/methods/list_objects/returns"]},
"group#b2fb7de3414f6ad6e39d95f41cfe4b7d8b0f5b452f5b685c1c8169d31e9e1a09":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"structural_metadata","ip":[20,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b2fb7de3414f6ad6e39d95f41cfe4b7d8b0f5b452f5b685c1c8169d31e9e1a09","unstructured":"unresolved","targets":["method_result:list_objects#/methods/list_objects/returns/properties/binding"]},
"group#5821b6e20b1951889ad0c08e8a298352fcd09901052c679c1ddb625f739ff2ad":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"code_schema","ip":[30,970],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5821b6e20b1951889ad0c08e8a298352fcd09901052c679c1ddb625f739ff2ad","unstructured":"yes","targets":["method_result:list_objects#/methods/list_objects/returns/properties/objects"]},
"group#3f24d5ac48bc4cdbe60753b88a2b0f261681d46c6bfc6854f3ed58c4fe3c32e2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"code_schema","ip":[20,980],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3f24d5ac48bc4cdbe60753b88a2b0f261681d46c6bfc6854f3ed58c4fe3c32e2","unstructured":"yes","targets":["method_result:list_objects#/methods/list_objects/returns/properties/objects/items"]},
"group#2e56c79ce8dc3869487a22f258590ac4a3ede18abc33ad8d5ae0cd0c8c211ec2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"code_schema","ip":[30,980],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2e56c79ce8dc3869487a22f258590ac4a3ede18abc33ad8d5ae0cd0c8c211ec2","unstructured":"yes","targets":["method_input:query#/methods/query/args"]},
"group#5fd0bc0f47840fe9d52da9c6193262241848971331124606728c359b0e0c41af":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"code_schema","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5fd0bc0f47840fe9d52da9c6193262241848971331124606728c359b0e0c41af","unstructured":"no","targets":["method_input:query#/methods/query/args/additionalProperties"]},
"group#e6d540674e3382743c4ed94818fc990791f0105ed7561c31985b35c65228e037":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"code_schema","ip":[30,980],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e6d540674e3382743c4ed94818fc990791f0105ed7561c31985b35c65228e037","unstructured":"unresolved","targets":["method_input:query#/methods/query/args/properties/exposure/anyOf/0"]},
"group#40bb2f41f63932c72ec58f1d7e2b65710637645d1c7d98ea5cb3bf7fc08cb9c9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"code_schema","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"40bb2f41f63932c72ec58f1d7e2b65710637645d1c7d98ea5cb3bf7fc08cb9c9","unstructured":"no","targets":["method_input:query#/methods/query/args/properties/exposure/anyOf/1"]},
"group#5389fcb37ddfdf20e9f012d194d436eeace1cfc703b94c86a64e1ebebae3f6ef":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"code_schema","ip":[20,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5389fcb37ddfdf20e9f012d194d436eeace1cfc703b94c86a64e1ebebae3f6ef","unstructured":"unresolved","targets":["method_input:query#/methods/query/args/properties/plugin_ids"]},
"group#1c2c32af4e57f1b774a221bcc5425465acee50bf7ecd694345ba38b414fda6e1":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"structural_metadata","ip":[20,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1c2c32af4e57f1b774a221bcc5425465acee50bf7ecd694345ba38b414fda6e1","unstructured":"yes","targets":["method_input:query#/methods/query/args/properties/plugin_ids/items"]},
"group#c9e3c890b8513dd0ea41139e7dd1f21310e2fc3d4040b5e03f31a0dc11a0b564":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"code_schema","ip":[30,970],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c9e3c890b8513dd0ea41139e7dd1f21310e2fc3d4040b5e03f31a0dc11a0b564","unstructured":"unresolved","targets":["method_result:query#/methods/query/returns"]},
"group#2a1107698ae2f5509f8f5957ee2789cffc908a3c2cd976bc8ab9b44b590e2b4e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"code_schema","ip":[20,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2a1107698ae2f5509f8f5957ee2789cffc908a3c2cd976bc8ab9b44b590e2b4e","unstructured":"unresolved","targets":["method_result:query#/methods/query/returns/properties/binding"]},
"group#6d4e7e3aae9c3adb7c50674d9bbde81b8757633a4b917abc0492763bf4bf4f5c":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_2cce6fbde62d2997efd282ad_structured-v3_0","chunk_sha256":"48dedab0ea5bbdb7da3531c487fadd72be6645371be888bd8c68471477cd42b6","source_sha256":"4f9e277a177adbcca9527612ce450a33dc6096773fa229d413d801d196c61985","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_assessment-results_schema.json","version_id":"ver_2cce6fbde62d2997efd282ad"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":490,"context":"code_schema"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"6d4e7e3aae9c3adb7c50674d9bbde81b8757633a4b917abc0492763bf4bf4f5c","unstructured":"yes","targets":["method_result:query#/methods/query/returns/properties/results"]},
"group#79f7d3d81f392321756def9e8b3feadc3ddf18bdc9e1df4dbe173c878dcd9dd2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"code_schema","ip":[30,970],"pii":[140,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"79f7d3d81f392321756def9e8b3feadc3ddf18bdc9e1df4dbe173c878dcd9dd2","unstructured":"yes","targets":["method_result:query#/methods/query/returns/properties/results/items"]}
}"####,
    }
}
// End source-owned Jev field context.
