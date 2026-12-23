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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8edf9328095b60fc38358cfba6afb0e3d9a3a999392386fea43e90f7072c920a","unstructured":"yes"} */ pub plugin_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"51f36947e4686b26098835cc44898df3828c472dc7da9c48bd63d54170ec46a9","unstructured":"yes"} */ pub object_path: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"a47fb6640a3b67cbc5273a33544d5178f3e1e9e39f163a61d6d2869bef0690cc","unstructured":"yes"} */ pub schema_hash: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0dade21421cd056c3ea6f3e73925e8969f22b40b14b5bbcf2df43a899f53a01e","unstructured":"unresolved"} */ pub exposure: PublicObjectExposure,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"df0c1d4dc8976e53923269c5264520490c0b0741182a8ae5aa0c2e2b4ce63511","unstructured":"no"} */ pub state_bytes: u64,
}

/// Schema-owned dynamic content inside a typed, generation-bound envelope.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct DataStoreObject {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"af0f89cb2737cd4b3546545fb7bd82542d8a5b2a0cac124696ad2ad433ea3a0b","unstructured":"unresolved"} */ pub reference: DataStoreObjectRef,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_2cce6fbde62d2997efd282ad_structured-v3_6","chunk_sha256":"0dcbb4154ea89794a22ce4a67582fb873922a3fcfa92d04a37fb97e8a43aa4a0","source_sha256":"4f9e277a177adbcca9527612ce450a33dc6096773fa229d413d801d196c61985","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_assessment-results_schema.json","version_id":"ver_2cce6fbde62d2997efd282ad"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"dd3fa244017cbb499b13904937d25996fbdbaaaf5ce547132f0454e1da6081bf","unstructured":"yes"} */ /// Structurally exact JSON parsed from the manifest-pinned sealed plugin
    /// schema. `reference.schema_hash` binds it to the original sealed bytes.
    pub schema: serde_json::Value,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"a385652c818205a0aa8a7a90b7314149c79923aced96d1a597dfe783540e9098","unstructured":"yes"} */ /// Policy-filtered committed state. `None` is explained by `exposure`.
    pub state: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SnapshotBinding {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b27043bc14a59eac2d9ee5f3c0b009de4c1091d3e2fe3974d3b836aa0a7ad5f2","unstructured":"no"} */ pub generation: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"bcb5be496e4abe1d39269a7d5a79081ca7dcff6523286ab79c329da4c9ed0004","unstructured":"yes"} */ pub catalog_hash: String,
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7d84921d6fadf8bd2c12710de2878c3f6c532a85429e4712b04882d0cc54531b","unstructured":"no"} */ /// Optional exact exposure class; no arbitrary query language is accepted.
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
"group#8edf9328095b60fc38358cfba6afb0e3d9a3a999392386fea43e90f7072c920a":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8edf9328095b60fc38358cfba6afb0e3d9a3a999392386fea43e90f7072c920a","unstructured":"yes","targets":["method_result:export#/methods/export/returns/$defs/DataStoreObjectRef/properties/plugin_id","method_result:get_object#/methods/get_object/returns/$defs/DataStoreObjectRef/properties/plugin_id","method_result:list_objects#/methods/list_objects/returns/$defs/DataStoreObjectRef/properties/plugin_id","method_result:query#/methods/query/returns/$defs/DataStoreObjectRef/properties/plugin_id"]},
"group#51f36947e4686b26098835cc44898df3828c472dc7da9c48bd63d54170ec46a9":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"51f36947e4686b26098835cc44898df3828c472dc7da9c48bd63d54170ec46a9","unstructured":"yes","targets":["method_result:export#/methods/export/returns/$defs/DataStoreObjectRef/properties/object_path","method_result:get_object#/methods/get_object/returns/$defs/DataStoreObjectRef/properties/object_path","method_result:list_objects#/methods/list_objects/returns/$defs/DataStoreObjectRef/properties/object_path","method_result:query#/methods/query/returns/$defs/DataStoreObjectRef/properties/object_path"]},
"group#a47fb6640a3b67cbc5273a33544d5178f3e1e9e39f163a61d6d2869bef0690cc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"a47fb6640a3b67cbc5273a33544d5178f3e1e9e39f163a61d6d2869bef0690cc","unstructured":"yes","targets":["method_result:export#/methods/export/returns/$defs/DataStoreObjectRef/properties/schema_hash","method_result:get_object#/methods/get_object/returns/$defs/DataStoreObjectRef/properties/schema_hash","method_result:list_objects#/methods/list_objects/returns/$defs/DataStoreObjectRef/properties/schema_hash","method_result:query#/methods/query/returns/$defs/DataStoreObjectRef/properties/schema_hash"]},
"group#0dade21421cd056c3ea6f3e73925e8969f22b40b14b5bbcf2df43a899f53a01e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0dade21421cd056c3ea6f3e73925e8969f22b40b14b5bbcf2df43a899f53a01e","unstructured":"unresolved","targets":["method_result:export#/methods/export/returns/$defs/DataStoreObjectRef/properties/exposure","method_result:get_object#/methods/get_object/returns/$defs/DataStoreObjectRef/properties/exposure","method_result:list_objects#/methods/list_objects/returns/$defs/DataStoreObjectRef/properties/exposure","method_result:query#/methods/query/returns/$defs/DataStoreObjectRef/properties/exposure"]},
"group#df0c1d4dc8976e53923269c5264520490c0b0741182a8ae5aa0c2e2b4ce63511":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"df0c1d4dc8976e53923269c5264520490c0b0741182a8ae5aa0c2e2b4ce63511","unstructured":"no","targets":["method_result:export#/methods/export/returns/$defs/DataStoreObjectRef/properties/state_bytes","method_result:get_object#/methods/get_object/returns/$defs/DataStoreObjectRef/properties/state_bytes","method_result:list_objects#/methods/list_objects/returns/$defs/DataStoreObjectRef/properties/state_bytes","method_result:query#/methods/query/returns/$defs/DataStoreObjectRef/properties/state_bytes"]},
"group#af0f89cb2737cd4b3546545fb7bd82542d8a5b2a0cac124696ad2ad433ea3a0b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"af0f89cb2737cd4b3546545fb7bd82542d8a5b2a0cac124696ad2ad433ea3a0b","unstructured":"unresolved","targets":["method_result:export#/methods/export/returns/$defs/DataStoreObject/properties/reference","method_result:get_object#/methods/get_object/returns/$defs/DataStoreObject/properties/reference","method_result:query#/methods/query/returns/$defs/DataStoreObject/properties/reference"]},
"group#dd3fa244017cbb499b13904937d25996fbdbaaaf5ce547132f0454e1da6081bf":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_2cce6fbde62d2997efd282ad_structured-v3_6","chunk_sha256":"0dcbb4154ea89794a22ce4a67582fb873922a3fcfa92d04a37fb97e8a43aa4a0","source_sha256":"4f9e277a177adbcca9527612ce450a33dc6096773fa229d413d801d196c61985","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_assessment-results_schema.json","version_id":"ver_2cce6fbde62d2997efd282ad"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"dd3fa244017cbb499b13904937d25996fbdbaaaf5ce547132f0454e1da6081bf","unstructured":"yes","targets":["method_result:export#/methods/export/returns/$defs/DataStoreObject/properties/schema","method_result:get_object#/methods/get_object/returns/$defs/DataStoreObject/properties/schema","method_result:query#/methods/query/returns/$defs/DataStoreObject/properties/schema"]},
"group#a385652c818205a0aa8a7a90b7314149c79923aced96d1a597dfe783540e9098":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"a385652c818205a0aa8a7a90b7314149c79923aced96d1a597dfe783540e9098","unstructured":"yes","targets":["method_result:export#/methods/export/returns/$defs/DataStoreObject/properties/state","method_result:get_object#/methods/get_object/returns/$defs/DataStoreObject/properties/state","method_result:query#/methods/query/returns/$defs/DataStoreObject/properties/state"]},
"group#b27043bc14a59eac2d9ee5f3c0b009de4c1091d3e2fe3974d3b836aa0a7ad5f2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b27043bc14a59eac2d9ee5f3c0b009de4c1091d3e2fe3974d3b836aa0a7ad5f2","unstructured":"no","targets":["method_result:export#/methods/export/returns/$defs/SnapshotBinding/properties/generation","method_result:get_object#/methods/get_object/returns/$defs/SnapshotBinding/properties/generation","method_result:get_stats#/methods/get_stats/returns/$defs/SnapshotBinding/properties/generation","method_result:list_objects#/methods/list_objects/returns/$defs/SnapshotBinding/properties/generation","method_result:query#/methods/query/returns/$defs/SnapshotBinding/properties/generation"]},
"group#bcb5be496e4abe1d39269a7d5a79081ca7dcff6523286ab79c329da4c9ed0004":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"bcb5be496e4abe1d39269a7d5a79081ca7dcff6523286ab79c329da4c9ed0004","unstructured":"yes","targets":["method_result:export#/methods/export/returns/$defs/SnapshotBinding/properties/catalog_hash","method_result:get_object#/methods/get_object/returns/$defs/SnapshotBinding/properties/catalog_hash","method_result:get_stats#/methods/get_stats/returns/$defs/SnapshotBinding/properties/catalog_hash","method_result:list_objects#/methods/list_objects/returns/$defs/SnapshotBinding/properties/catalog_hash","method_result:query#/methods/query/returns/$defs/SnapshotBinding/properties/catalog_hash"]},
"group#7d84921d6fadf8bd2c12710de2878c3f6c532a85429e4712b04882d0cc54531b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7d84921d6fadf8bd2c12710de2878c3f6c532a85429e4712b04882d0cc54531b","unstructured":"no","targets":["method_input:query#/methods/query/args/properties/exposure"]},
"group#47354ed763e21dad6ee26cd65c371072a6c285d6169cbb8392294ceea6b348ed":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"47354ed763e21dad6ee26cd65c371072a6c285d6169cbb8392294ceea6b348ed","unstructured":"yes","targets":["state#/fields/catalog_hash"]},
"group#f7290e65d6f36c655ef5caa31d9297176781bf62125c2e9800ce94110d32fa15":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f7290e65d6f36c655ef5caa31d9297176781bf62125c2e9800ce94110d32fa15","unstructured":"no","targets":["state#/fields/generation"]},
"group#307f32c4a1eb8e66c20f5c167ddd06084b82f7f414fe9f2cded29e4fb26d7559":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"307f32c4a1eb8e66c20f5c167ddd06084b82f7f414fe9f2cded29e4fb26d7559","unstructured":"no","targets":["state#/fields/object_count"]},
"group#a2004ba1955fecb182cf028eb81679e07343be7090df4bcbaaf0cd32fd06fabe":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_5110e9346585a29f0d050ece_structured-v3_1","chunk_sha256":"f1572e54bf9256b9751631bb036058f9d861982f9e035412022fa0615cc51cee","source_sha256":"99350de5e6f86864691ff87091a5ef07c0698abc1f5511e026a83c2a1f56b36e","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/docs/reference/third-party-result-schema-IBM-SCC.md","version_id":"ver_5110e9346585a29f0d050ece"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"a2004ba1955fecb182cf028eb81679e07343be7090df4bcbaaf0cd32fd06fabe","unstructured":"yes","targets":["state#/fields/objects"]},
"group#4a470760f8985a3200b7953024b6c539721b097cd18e4c3c364351028999b70f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4a470760f8985a3200b7953024b6c539721b097cd18e4c3c364351028999b70f","unstructured":"yes","targets":["state#/fields/objects/field_type/array"]},
"group#837024b9146decb516234f25c025cfb8170d09da6cdaa25f8a111c3e506ed69f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"837024b9146decb516234f25c025cfb8170d09da6cdaa25f8a111c3e506ed69f","unstructured":"unresolved","targets":["state#/fields/objects/field_type/array/object/exposure"]},
"group#742c9c447a3459097f4647d7841d70c6c59b39f7797152fed88708e476d0044f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"742c9c447a3459097f4647d7841d70c6c59b39f7797152fed88708e476d0044f","unstructured":"unresolved","targets":["state#/fields/objects/field_type/array/object/exposure/field_type/one_of/0"]},
"group#80e6b8eded3cf24e4c0dc8780f542cc996cde3effbbc26aac373bce250456f18":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"80e6b8eded3cf24e4c0dc8780f542cc996cde3effbbc26aac373bce250456f18","unstructured":"unresolved","targets":["state#/fields/objects/field_type/array/object/exposure/field_type/one_of/1"]},
"group#7ccfea262b5b80949c1b605d9c7a498eafbf72e5ac064d40c3da940b7511e98d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7ccfea262b5b80949c1b605d9c7a498eafbf72e5ac064d40c3da940b7511e98d","unstructured":"unresolved","targets":["state#/fields/objects/field_type/array/object/exposure/field_type/one_of/2"]},
"group#f7941ffc82d024024698c8310dff04cc6d83ddc0a0b296309ccbb042a716fe1a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f7941ffc82d024024698c8310dff04cc6d83ddc0a0b296309ccbb042a716fe1a","unstructured":"yes","targets":["state#/fields/objects/field_type/array/object/object_path"]},
"group#557c01d61d3d377364a3db4b59d1ca225df7816cd88e8bddf9b785f3c273cd00":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"557c01d61d3d377364a3db4b59d1ca225df7816cd88e8bddf9b785f3c273cd00","unstructured":"yes","targets":["state#/fields/objects/field_type/array/object/plugin_id"]},
"group#06b585821950b06f74c11f18bc52992ed1f326d36674c1ea8561a90d1fca0cc9":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"06b585821950b06f74c11f18bc52992ed1f326d36674c1ea8561a90d1fca0cc9","unstructured":"yes","targets":["state#/fields/objects/field_type/array/object/schema_hash"]},
"group#4f4292435e65f5b1bf63cf50e46631efc42a1c8befe86b4a8648d5226306d1a9":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"4f4292435e65f5b1bf63cf50e46631efc42a1c8befe86b4a8648d5226306d1a9","unstructured":"no","targets":["state#/fields/objects/field_type/array/object/state_bytes"]},
"group#041d747c85d9a6b142f0623cde61742ea3311705e333d16cf6afa8d4b90fdc33":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"041d747c85d9a6b142f0623cde61742ea3311705e333d16cf6afa8d4b90fdc33","unstructured":"no","targets":["state#/fields/present_count"]},
"group#f1de6cff8c09fa7a82f3382cdeda63dac7d8934f83d0ccac3524cc9b4c443b8d":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"f1de6cff8c09fa7a82f3382cdeda63dac7d8934f83d0ccac3524cc9b4c443b8d","unstructured":"no","targets":["state#/fields/state_bytes"]},
"group#1715ecf753a4e817d227ae09c68c5eb51887fb3fead3ae046ba1de22d38eb725":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"1715ecf753a4e817d227ae09c68c5eb51887fb3fead3ae046ba1de22d38eb725","unstructured":"no","targets":["state#/fields/unobserved_count"]},
"group#f9bf36cea1593820da2cccb670ae5af1285544e53ddc1f0a648d5fa3a3bfa623":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"f9bf36cea1593820da2cccb670ae5af1285544e53ddc1f0a648d5fa3a3bfa623","unstructured":"no","targets":["state#/fields/withheld_count"]},
"group#995a53728af46e672709afa3581943c68d929826565f2eb97b481c7ea8692d98":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"995a53728af46e672709afa3581943c68d929826565f2eb97b481c7ea8692d98","unstructured":"unresolved","targets":["method_input:export#/methods/export/args"]},
"group#ab0f14ee83f572ece2aa8b10be1abf4287fd58113281307129aaf52ae5ae8bbd":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ab0f14ee83f572ece2aa8b10be1abf4287fd58113281307129aaf52ae5ae8bbd","unstructured":"no","targets":["method_input:export#/methods/export/args/additionalProperties"]},
"group#2da5645f6b97081ae07d28cdb790ee6b692c4a5995528537cfa40ed7b62da216":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2da5645f6b97081ae07d28cdb790ee6b692c4a5995528537cfa40ed7b62da216","unstructured":"yes","targets":["method_input:export#/methods/export/args/properties/plugin_ids"]},
"group#3d7f2d9e28a6bdf3651c039b695109b851a69162105e74761acbd7edd05cef96":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3d7f2d9e28a6bdf3651c039b695109b851a69162105e74761acbd7edd05cef96","unstructured":"yes","targets":["method_input:export#/methods/export/args/properties/plugin_ids/items"]},
"group#06e55deec7ba465dd98ede1226edf69d23e6c009cf078a7ea2158127a21e98b9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"06e55deec7ba465dd98ede1226edf69d23e6c009cf078a7ea2158127a21e98b9","unstructured":"yes","targets":["method_result:export#/methods/export/returns"]},
"group#60fc04741d1a29b12c465cd19ae148ace56dcdaf633fc47cc57aea9c0c1a20f6":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_2cce6fbde62d2997efd282ad_structured-v3_0","chunk_sha256":"48dedab0ea5bbdb7da3531c487fadd72be6645371be888bd8c68471477cd42b6","source_sha256":"4f9e277a177adbcca9527612ce450a33dc6096773fa229d413d801d196c61985","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_assessment-results_schema.json","version_id":"ver_2cce6fbde62d2997efd282ad"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"60fc04741d1a29b12c465cd19ae148ace56dcdaf633fc47cc57aea9c0c1a20f6","unstructured":"yes","targets":["method_result:export#/methods/export/returns/$defs/DataStoreObject","method_result:get_object#/methods/get_object/returns/$defs/DataStoreObject","method_result:query#/methods/query/returns/$defs/DataStoreObject"]},
"group#f9462110923b1e9f8b2e97f84a7b0154eb11341aed09dacc3f5f42271b4b1f9c":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"f9462110923b1e9f8b2e97f84a7b0154eb11341aed09dacc3f5f42271b4b1f9c","unstructured":"yes","targets":["method_result:export#/methods/export/returns/$defs/DataStoreObjectRef","method_result:get_object#/methods/get_object/returns/$defs/DataStoreObjectRef","method_result:list_objects#/methods/list_objects/returns/$defs/DataStoreObjectRef","method_result:query#/methods/query/returns/$defs/DataStoreObjectRef"]},
"group#6964e6b1bb46401d66d2eeed306a99dcac04716a139d4525bb438f0dddd88a62":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6964e6b1bb46401d66d2eeed306a99dcac04716a139d4525bb438f0dddd88a62","unstructured":"yes","targets":["method_input:query#/methods/query/args/$defs/PublicObjectExposure","method_result:export#/methods/export/returns/$defs/PublicObjectExposure","method_result:get_object#/methods/get_object/returns/$defs/PublicObjectExposure","method_result:list_objects#/methods/list_objects/returns/$defs/PublicObjectExposure","method_result:query#/methods/query/returns/$defs/PublicObjectExposure"]},
"group#ef66aef41b9fc3fd3722059bea63cd0c699ffa1b47e9c44030fb2e275ac09ca1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ef66aef41b9fc3fd3722059bea63cd0c699ffa1b47e9c44030fb2e275ac09ca1","unstructured":"yes","targets":["method_input:query#/methods/query/args/$defs/PublicObjectExposure/oneOf/0","method_result:export#/methods/export/returns/$defs/PublicObjectExposure/oneOf/0","method_result:get_object#/methods/get_object/returns/$defs/PublicObjectExposure/oneOf/0","method_result:list_objects#/methods/list_objects/returns/$defs/PublicObjectExposure/oneOf/0","method_result:query#/methods/query/returns/$defs/PublicObjectExposure/oneOf/0"]},
"group#9781bd244a5f2783c639aeebc3b44213aa0e20acc8dadafb3a0fcf770417ba54":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9781bd244a5f2783c639aeebc3b44213aa0e20acc8dadafb3a0fcf770417ba54","unstructured":"yes","targets":["method_input:query#/methods/query/args/$defs/PublicObjectExposure/oneOf/1","method_result:export#/methods/export/returns/$defs/PublicObjectExposure/oneOf/1","method_result:get_object#/methods/get_object/returns/$defs/PublicObjectExposure/oneOf/1","method_result:list_objects#/methods/list_objects/returns/$defs/PublicObjectExposure/oneOf/1","method_result:query#/methods/query/returns/$defs/PublicObjectExposure/oneOf/1"]},
"group#f1a7b778d3760b43f6a5ca8acaf4d859983b1ce99465fef9b4684f65956a4a5a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f1a7b778d3760b43f6a5ca8acaf4d859983b1ce99465fef9b4684f65956a4a5a","unstructured":"yes","targets":["method_input:query#/methods/query/args/$defs/PublicObjectExposure/oneOf/2","method_result:export#/methods/export/returns/$defs/PublicObjectExposure/oneOf/2","method_result:get_object#/methods/get_object/returns/$defs/PublicObjectExposure/oneOf/2","method_result:list_objects#/methods/list_objects/returns/$defs/PublicObjectExposure/oneOf/2","method_result:query#/methods/query/returns/$defs/PublicObjectExposure/oneOf/2"]},
"group#1ee9e6efe5d57d4da90dfdc262a1fed1eb07b772183baf02f781542a4980c683":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1ee9e6efe5d57d4da90dfdc262a1fed1eb07b772183baf02f781542a4980c683","unstructured":"yes","targets":["method_result:export#/methods/export/returns/$defs/SnapshotBinding","method_result:get_object#/methods/get_object/returns/$defs/SnapshotBinding","method_result:get_stats#/methods/get_stats/returns/$defs/SnapshotBinding","method_result:list_objects#/methods/list_objects/returns/$defs/SnapshotBinding","method_result:query#/methods/query/returns/$defs/SnapshotBinding"]},
"group#12fd7316340d5509522082a14164dc7fedd78c50257d380006fd9d82f94ab1ad":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"12fd7316340d5509522082a14164dc7fedd78c50257d380006fd9d82f94ab1ad","unstructured":"unresolved","targets":["method_result:export#/methods/export/returns/properties/binding"]},
"group#58ec026354eb474e7df41b6f085c3810539c515426b93e5decf6ce47a9c71b82":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"58ec026354eb474e7df41b6f085c3810539c515426b93e5decf6ce47a9c71b82","unstructured":"yes","targets":["method_result:export#/methods/export/returns/properties/objects"]},
"group#7240c9542a0e640eff3245ac926d2fb2b3cc3ca071ab05c494b4c8e3450d17d4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7240c9542a0e640eff3245ac926d2fb2b3cc3ca071ab05c494b4c8e3450d17d4","unstructured":"yes","targets":["method_result:export#/methods/export/returns/properties/objects/items"]},
"group#2888a917fd767341079adf1fb270b460150b7a448cef74d39765fbc805966407":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2888a917fd767341079adf1fb270b460150b7a448cef74d39765fbc805966407","unstructured":"unresolved","targets":["method_input:get_object#/methods/get_object/args"]},
"group#bffa736ac70c626814058ed164f93ac7da5e3e4005f657f758b2a4ffe44659ff":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bffa736ac70c626814058ed164f93ac7da5e3e4005f657f758b2a4ffe44659ff","unstructured":"no","targets":["method_input:get_object#/methods/get_object/args/additionalProperties"]},
"group#c25c77c13943adfd80c0767fcdb97bd11c081520aa7c2e52f1e66a00ee7bae3f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c25c77c13943adfd80c0767fcdb97bd11c081520aa7c2e52f1e66a00ee7bae3f","unstructured":"yes","targets":["method_input:get_object#/methods/get_object/args/properties/plugin_id"]},
"group#d8d3e8aed29d7b2f3b2e1b3b9abd794af7d3bfddeb8e6f50147564d6040b780e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d8d3e8aed29d7b2f3b2e1b3b9abd794af7d3bfddeb8e6f50147564d6040b780e","unstructured":"yes","targets":["method_result:get_object#/methods/get_object/returns"]},
"group#60e5595912d0e5f8bc325f22fb3b367836884ad982d7e096aaafb400f698e300":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"60e5595912d0e5f8bc325f22fb3b367836884ad982d7e096aaafb400f698e300","unstructured":"unresolved","targets":["method_result:get_object#/methods/get_object/returns/properties/binding"]},
"group#ea20c517d5aed1bcdc720da32c751d2500f7e272f77ba14538508806fe683803":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ea20c517d5aed1bcdc720da32c751d2500f7e272f77ba14538508806fe683803","unstructured":"yes","targets":["method_result:get_object#/methods/get_object/returns/properties/object"]},
"group#ebd00f4a64b554236e7692127de121b69c757b3c5617cee85587736e5b5df14c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ebd00f4a64b554236e7692127de121b69c757b3c5617cee85587736e5b5df14c","unstructured":"no","targets":["method_input:get_stats#/methods/get_stats/args"]},
"group#892358855b301f607fba2ff4cb57bfaae7548267bd402f5a0283f2c10ea83f9a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"892358855b301f607fba2ff4cb57bfaae7548267bd402f5a0283f2c10ea83f9a","unstructured":"no","targets":["method_input:get_stats#/methods/get_stats/args/additionalProperties"]},
"group#9742509f601f0296b2576984f977fa2ed6d5ecf9c50c4f593a9091b96120946c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9742509f601f0296b2576984f977fa2ed6d5ecf9c50c4f593a9091b96120946c","unstructured":"yes","targets":["method_result:get_stats#/methods/get_stats/returns"]},
"group#b0f50a8963c495e5f2d97f33bbe4d197533364ad16e6cd7a626422cf7913bf61":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b0f50a8963c495e5f2d97f33bbe4d197533364ad16e6cd7a626422cf7913bf61","unstructured":"unresolved","targets":["method_result:get_stats#/methods/get_stats/returns/properties/binding"]},
"group#ec70d1fda1f01d685fdd1bea44bfe6a072ce2a9fa1eb173583c6d050e19a1e3d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"ec70d1fda1f01d685fdd1bea44bfe6a072ce2a9fa1eb173583c6d050e19a1e3d","unstructured":"no","targets":["method_result:get_stats#/methods/get_stats/returns/properties/object_count"]},
"group#ef93afdd688f614f6d6a8ba14f5cb5e142052ab1882d7a80e9bfbc9481755dad":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"ef93afdd688f614f6d6a8ba14f5cb5e142052ab1882d7a80e9bfbc9481755dad","unstructured":"no","targets":["method_result:get_stats#/methods/get_stats/returns/properties/present_count"]},
"group#0592a1782227f42283a7cd857da8444d708d1fcc394e7ef2b9a6343049a0e6ed":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"0592a1782227f42283a7cd857da8444d708d1fcc394e7ef2b9a6343049a0e6ed","unstructured":"no","targets":["method_result:get_stats#/methods/get_stats/returns/properties/state_bytes"]},
"group#81ad6835caa64d35bb9e12318990da09a965a143a311809f2a2045aa56b892bc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"81ad6835caa64d35bb9e12318990da09a965a143a311809f2a2045aa56b892bc","unstructured":"no","targets":["method_result:get_stats#/methods/get_stats/returns/properties/unobserved_count"]},
"group#650ef6b0ec18b406b66987122d00ae70331e2299704f636b7339bbc0273fc849":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"650ef6b0ec18b406b66987122d00ae70331e2299704f636b7339bbc0273fc849","unstructured":"no","targets":["method_result:get_stats#/methods/get_stats/returns/properties/withheld_count"]},
"group#521d4b0711540623eb910f4d3571542b613215ef5027f4b954d854ee147046db":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"521d4b0711540623eb910f4d3571542b613215ef5027f4b954d854ee147046db","unstructured":"no","targets":["method_input:list_objects#/methods/list_objects/args"]},
"group#499cb764480387af05139af5cdeb99aa7d8eb4aef3561ddc7c8632d439fa06ac":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"499cb764480387af05139af5cdeb99aa7d8eb4aef3561ddc7c8632d439fa06ac","unstructured":"no","targets":["method_input:list_objects#/methods/list_objects/args/additionalProperties"]},
"group#e15d66900b6fcc18c8eb80d026f7dea6d3f7eeef5b07b9ff02831c3f68ec1f2d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e15d66900b6fcc18c8eb80d026f7dea6d3f7eeef5b07b9ff02831c3f68ec1f2d","unstructured":"unresolved","targets":["method_input:list_objects#/methods/list_objects/args/properties/plugin_ids"]},
"group#7ad260fb519bdb4c925d2dea4ef667fdeb027252f473c10f854fdf280a1c57f7":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7ad260fb519bdb4c925d2dea4ef667fdeb027252f473c10f854fdf280a1c57f7","unstructured":"yes","targets":["method_input:list_objects#/methods/list_objects/args/properties/plugin_ids/items"]},
"group#a0ea78522ee3b9ab83a64881334d778d96ef2cef87dd9aa00d77790983a4d949":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a0ea78522ee3b9ab83a64881334d778d96ef2cef87dd9aa00d77790983a4d949","unstructured":"unresolved","targets":["method_result:list_objects#/methods/list_objects/returns"]},
"group#47dd86b7b218b8f28c4414fdb725563c395fa8bee8490ba9565353a58fb102e3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"47dd86b7b218b8f28c4414fdb725563c395fa8bee8490ba9565353a58fb102e3","unstructured":"unresolved","targets":["method_result:list_objects#/methods/list_objects/returns/properties/binding"]},
"group#2878e939d002c1e79ec36f0cd671215e859ed5d49cba6697f51d74451b22f173":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2878e939d002c1e79ec36f0cd671215e859ed5d49cba6697f51d74451b22f173","unstructured":"yes","targets":["method_result:list_objects#/methods/list_objects/returns/properties/objects"]},
"group#1dccdd6bef810af1c0fdc440540ba5aa11c810a3dd85304a350bdc29fe280e17":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1dccdd6bef810af1c0fdc440540ba5aa11c810a3dd85304a350bdc29fe280e17","unstructured":"yes","targets":["method_result:list_objects#/methods/list_objects/returns/properties/objects/items"]},
"group#6a78f8a7a444f50883748d9e458379d09069acb5f521c6ed3573ecd8dabe1af7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6a78f8a7a444f50883748d9e458379d09069acb5f521c6ed3573ecd8dabe1af7","unstructured":"yes","targets":["method_input:query#/methods/query/args"]},
"group#9c539459e67fa7921425cb3a8c8717f61a39283f24797a2f0cd71e89c58ab765":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9c539459e67fa7921425cb3a8c8717f61a39283f24797a2f0cd71e89c58ab765","unstructured":"no","targets":["method_input:query#/methods/query/args/additionalProperties"]},
"group#f538a982f192cd0b24f8d732b7d4b88a6d3ed65fbb9fc72bc67ff8f8e8c557ff":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f538a982f192cd0b24f8d732b7d4b88a6d3ed65fbb9fc72bc67ff8f8e8c557ff","unstructured":"unresolved","targets":["method_input:query#/methods/query/args/properties/exposure/anyOf/0"]},
"group#0a53a209d01df85033fa163d8414125dcf0dca6e05061b51e0b7c91e272526d2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0a53a209d01df85033fa163d8414125dcf0dca6e05061b51e0b7c91e272526d2","unstructured":"no","targets":["method_input:query#/methods/query/args/properties/exposure/anyOf/1"]},
"group#d1e5d2556cfe5b7094791dcaddd44d948a996f61a401828590f0a88c2ea83792":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d1e5d2556cfe5b7094791dcaddd44d948a996f61a401828590f0a88c2ea83792","unstructured":"unresolved","targets":["method_input:query#/methods/query/args/properties/plugin_ids"]},
"group#4a0cc2f43bdaeb7bc31f567f45b8af36357125c586d846c68ac6c9e302cc32b9":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4a0cc2f43bdaeb7bc31f567f45b8af36357125c586d846c68ac6c9e302cc32b9","unstructured":"yes","targets":["method_input:query#/methods/query/args/properties/plugin_ids/items"]},
"group#2e3af60b59be5ba9be5565429bb400ce501c1aa4f6ec6a981c213d307c728452":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2e3af60b59be5ba9be5565429bb400ce501c1aa4f6ec6a981c213d307c728452","unstructured":"unresolved","targets":["method_result:query#/methods/query/returns"]},
"group#3da2069c2827adaa1a4a6554e631446e08e2a12ca23c9c91143e2c418568a18d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3da2069c2827adaa1a4a6554e631446e08e2a12ca23c9c91143e2c418568a18d","unstructured":"unresolved","targets":["method_result:query#/methods/query/returns/properties/binding"]},
"group#d1cfd1063c75c4251da4ae000621d3485b729ec3e3605e0f249f4ead1f3cbe99":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_2cce6fbde62d2997efd282ad_structured-v3_0","chunk_sha256":"48dedab0ea5bbdb7da3531c487fadd72be6645371be888bd8c68471477cd42b6","source_sha256":"4f9e277a177adbcca9527612ce450a33dc6096773fa229d413d801d196c61985","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_assessment-results_schema.json","version_id":"ver_2cce6fbde62d2997efd282ad"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"d1cfd1063c75c4251da4ae000621d3485b729ec3e3605e0f249f4ead1f3cbe99","unstructured":"yes","targets":["method_result:query#/methods/query/returns/properties/results"]},
"group#bb9ad1030885fce3f2ba13c700c37cf3b726e8f49292dc919fd6ca716220c11c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bb9ad1030885fce3f2ba13c700c37cf3b726e8f49292dc919fd6ca716220c11c","unstructured":"yes","targets":["method_result:query#/methods/query/returns/properties/results/items"]}
}"####,
    }
}
// End source-owned Jev field context.
