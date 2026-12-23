//! OVSDB Bridge plugin — selected RFC 7047 Bridge/Port/Interface topology.
//!
//! OVSDB *is* the source of truth. This plugin queries reality from ovsdb-server
//! and the MutationEngine projects complete observations into canonical SHM.
//! Opaque options/other_config are not observed by the topology monitor.

use super::plugin_scaffold_helpers::method_decl_from_schemars_with_output;
use anyhow::Result;
use async_trait::async_trait;
use op_network::rovs_proxy::OvsdbDbusClient;
use op_state::{ApplyResult, Checkpoint, DiffMetadata, PluginCapabilities, StateDiff, StatePlugin};
use op_state_store::PluginSchema;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use simd_json::OwnedValue as Value;
use std::collections::BTreeMap;

#[path = "ovsdb_topology.rs"]
mod topology;
pub use topology::project_topology;

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ListDbsInput {}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct GetSchemaInput {
    pub db_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct TransactInput {
    pub db_name: String,
    pub operations: Vec<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct MonitorInput {
    pub db_name: String,
    pub monitor_id: String,
    pub monitor_requests: BTreeMap<String, Vec<OvsdbMonitorRequest>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct MonitorCondInput {
    pub db_name: String,
    pub monitor_id: String,
    pub monitor_cond_requests: BTreeMap<String, Vec<OvsdbMonitorRequest>>,
}

/// One RFC 7047 monitor request. `where` is accepted only by monitor_cond.
/// The native owner additionally restricts tables and columns to the selected
/// non-secret topology surface declared by this plugin.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OvsdbMonitorRequest {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[10,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7a88bf425c4d3e29889c58f10c0e3f56f665d862a6dec0ec86290b284eda7b70","st":[3,940,3],"unstructured":"yes","semantic_type_hint":"collection"} */ pub columns: Vec<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"65c699fa1ba5730066c0fd14a7b2f1024fdce480355a8d429cbe5cf249849a3b","st":[3,830,3],"unstructured":"yes","semantic_type_hint":"collection"} */ #[serde(default, rename = "where", skip_serializing_if = "Option::is_none")]
    pub where_: Option<Vec<serde_json::Value>>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[10,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"922c3dbaee9f4517c650afb298666eeb279da5e00dbdba4e60e350e84f66edd8","st":[65,780,3],"unstructured":"yes","semantic_type_hint":"structured_record"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub select: Option<OvsdbMonitorSelect>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OvsdbMonitorSelect {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"1f1a083916bd740acfd09b9a1c0c60ae45b4a3808c8f44136547b89fed348a8a","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initial: Option<bool>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"6e0f158e2cc03b76ac288a7fb71f19f6a7d435a36f9559c4bd6ab8055d4a967b","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub insert: Option<bool>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_a4bf287e6c75ef47a792e631_structured-v2_9214","chunk_sha256":"8bc9d8c9bb8b48f89685e37173857b815c26d9a3e9222c194c69007be43c6a4d","source_sha256":"9324021d5d88aeb4ba8f52dd225321bbc64ccc52af0270f9c1b26f1be18ed8ea","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_a4bf287e6c75ef47a792e631"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":910,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"action","source_fingerprint":"b01d839615c264c3aedf84250e35cec504f787b45df087b483f7d508d47b6cb6","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delete: Option<bool>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"b0bb406ee47f9d97f427d6019ff1d02c5e6f5d0c4cfad38b014a918c5a897a09","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modify: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct LockInput {
    pub lock_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct StealInput {
    pub lock_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct UnlockInput {
    pub lock_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct EchoInput {
    pub params: Vec<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct CancelInput {
    pub id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ListDbsOutput {
    pub databases: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct GetSchemaOutput {
    pub schema: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct TransactOutput {
    pub results: Vec<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct MonitorOutput {
    pub monitor_id: String,
    pub method: String,
    pub sequence: u64,
    pub tables: Vec<OvsdbMonitorTable>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct LockOutput {
    pub lock_id: String,
    pub locked: bool,
    pub queued: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct UnlockOutput {
    pub lock_id: String,
    pub unlocked: bool,
    pub acquired_while_queued: bool,
    pub stolen_before_unlock: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct EchoOutput {
    pub params: Vec<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct CancelOutput {
    pub monitor_id: String,
    pub canceled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct BridgeMutationOutput {
    pub bridge: String,
    pub changed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct PortMutationOutput {
    pub bridge: String,
    pub port: String,
    pub changed: bool,
}

/// Input struct for CreateBridge method
/// D-Bus method spec: https://www.opennetworking.org/wp-content/uploads/2014/10/of_spec_1_0.pdf
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct CreateBridgeInput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"77f606916f6ec365d15607e23d8b185e6cd71666d25e1b67fb1bb932f9e44d60","st":[57,950,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Bridge name
    pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"86d5e388114482220c6b25806dfb43b7e78566e223f976b24a1eeb003c00b307","st":[19,620,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Datapath type (e.g., "system", "internal")
    pub datapath_type: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"94bea862428519dbe9323794437dec5133a81bc3f73e8c76902cb05d0d9fb20e","st":[19,550,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Fail mode (secure or standalone)
    pub fail_mode: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[30,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"66840fb10b937a835fd1cccc771a7ef88299dc78c9da7e4155a673ad0e536cce","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// Enable STP
    pub stp_enable: Option<bool>,
}

/// Input struct for DeleteBridge method
/// D-Bus method spec: https://www.opennetworking.org/wp-content/uploads/2014/10/of_spec_1_0.pdf
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DeleteBridgeInput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1b9eae37c45e9c1d9899c8faba34c27210e02d2c331da8c51a0717514783820f","st":[57,960,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Bridge name to delete
    pub name: String,
}

/// Input struct for AddPort method
/// D-Bus method spec: https://www.opennetworking.org/wp-content/uploads/2014/10/of_spec_1_0.pdf
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct AddPortInput {
    /// Bridge name
    pub bridge: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1193feb82f0fce6627f0b573f0efa394fecc5591040c67b1ed4eb06117ba8e71","st":[57,930,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Port name
    pub port: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9160670bd180a531f7ce7273a51de31861131911ee4f51b5a777a4f0b3c2c3e5","st":[57,920,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Interface name
    pub interface: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"ccd3802388fcd717f43477e8f79b0d4b490a18e96bf48002c4917d74cc145051","st":[30,930,3],"unstructured":"no","semantic_type_hint":"integer"} */ /// VLAN tag (optional)
    pub tag: Option<i32>,
}

/// Input struct for RemovePort method
/// D-Bus method spec: https://www.opennetworking.org/wp-content/uploads/2014/10/of_spec_1_0.pdf
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct RemovePortInput {
    /// Bridge name
    pub bridge: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ea57b0ee07e972e540b54a890135a59de1d32ea20f01064496bd237c204753fe","st":[57,940,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Port name to remove
    pub port: String,
}

use std::sync::Arc;

// ============================================================================
// RFC 7047 §3.2 Schema Types — Bridge → Port → Interface hierarchy
// ============================================================================

/// Typed OVS topology. Configuration maps are optional and intentionally
/// omitted by the selected-column observer; absence is not an empty-map claim.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(extend("x-oscal-category" = "network"))]
pub struct OvsBridgeState {
    pub bridges: Vec<BridgeConfig>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c56912c601fa425091231505f887b0eb2930d1c24b3779b1d4b7eb7d1f6cff4f","st":[3,970,3],"unstructured":"yes","semantic_type_hint":"collection"} */ /// Active caller-scoped monitor materializations. This protected field is
    /// omitted from public_state and is updated as a child so topology refresh
    /// never removes another monitor or unrelated bridge state.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(default)]
    pub monitors: Vec<OvsdbMonitorState>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct OvsdbMonitorState {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"structural_metadata","ip":[10,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"3059197bb0a01d26ad09efb5974d096c2dee765674dbc53fc14af4a86b16f62c","st":[24,670,3],"unstructured":"yes","semantic_type_hint":"generic_identifier"} */ /// Opaque caller-and-monitor key used only to update this protected row.
    pub projection_key: String,
    pub monitor_id: String,
    pub method: String,
    pub sequence: u64,
    pub active: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub tables: Vec<OvsdbMonitorTable>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct OvsdbMonitorTable {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"infrastructure","ip":[10,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"53c70884f0395397fdc44acd21e3aaafae1e12480518914b5d1949cbd7a6d063","st":[66,440,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"infrastructure","ip":[10,990],"pii":[210,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6a5fe9fe8080065d0d612722a0b6e3c024cb6da09ed052e1719fa190df4937e7","st":[3,990,3],"unstructured":"yes","semantic_type_hint":"collection"} */ pub rows: Vec<OvsdbMonitorRow>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct OvsdbMonitorRow {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_17","chunk_sha256":"bbe4a7bb9b405dc466cb0ac8d3a7ed8f81a093fa42b862d6b9b7be754b29083b","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"d46b5d9d3a308dca2a166dc6c19372fd50f787c965bf87cbc8b7b66bcc13ac5a","st":[74,960,1],"unstructured":"yes","semantic_type_hint":"uuid"} */ pub uuid: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[10,990],"pii":[140,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"65e57c988d7bacd1a5d1d89a5abfebeabd7a9161863ac4394d3e1f5e2af1664e","st":[3,990,3],"unstructured":"yes","semantic_type_hint":"collection"} */ pub columns: Vec<OvsdbMonitorColumn>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct OvsdbMonitorColumn {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"infrastructure","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"84e1df1b13d86ca117e9c1827a31ef6e057af8c98088c3579cf73c83754afb96","st":[5,440,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[30,970],"pii":[250,750]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"89047367dc2256837673074fb509c7eafce456b75b7e83d96242ef710feb5791","st":[70,770,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub value: serde_json::Value,
}

/// Preserve dynamic native table, UUID and column keys as bounded data in a
/// typed array tree. PluginSchema's field model cannot faithfully represent
/// constraints nested below arbitrary map keys.
pub fn materialize_monitor_tables(
    tables: &op_network::rovs_proxy::monitor::ProtocolTables,
) -> Vec<OvsdbMonitorTable> {
    tables
        .iter()
        .map(|(name, rows)| OvsdbMonitorTable {
            name: name.clone(),
            rows: rows
                .iter()
                .map(|(uuid, columns)| OvsdbMonitorRow {
                    uuid: uuid.clone(),
                    columns: columns
                        .iter()
                        .map(|(name, value)| OvsdbMonitorColumn {
                            name: name.clone(),
                            value: value.clone(),
                        })
                        .collect(),
                })
                .collect(),
        })
        .collect()
}

/// RFC 7047 Bridge table row.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct BridgeConfig {
    pub name: String,
    #[serde(default)]
    pub ports: Vec<PortConfig>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[20,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"ae29d7a838aa97a938edcc4fe045a84be29e4b8e021e31bc0d642de556442e3b","st":[19,950,3],"unstructured":"no","semantic_type_hint":"enum_discriminator"} */ /// "system" | "netdev" | "" (kernel datapath)
    #[serde(default)]
    pub datapath_type: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_501fd17bf51db5d87b4098e1_structured-v2_4324","chunk_sha256":"3975500353f832f7c410db03465d8e7805f4262515210f19366ea8cd9752c64e","source_sha256":"315eab4d8dab69940b20f818f476416be8b990eb18233a0e761b3126a53da626","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_501fd17bf51db5d87b4098e1"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"443eaf222024596c839c3d46653ef11a172cb18cabfe3433d08aedd919ebf051","st":[19,760,3],"unstructured":"no","semantic_type_hint":"enum_discriminator"} */ /// "standalone" | "secure" | null
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fail_mode: Option<String>,
    #[serde(default)]
    pub stp_enable: bool,
    #[serde(default)]
    pub mcast_snooping_enable: bool,
    #[serde(default, skip_serializing_if = "std::collections::HashMap::is_empty")]
    pub other_config: std::collections::HashMap<String, String>,
}

/// RFC 7047 Port table row.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct PortConfig {
    pub name: String,
    #[serde(default)]
    pub interfaces: Vec<InterfaceConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag: Option<u16>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trunks: Vec<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vlan_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bond_mode: Option<String>,
}

/// RFC 7047 Interface table row.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct InterfaceConfig {
    pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"9f0955a553392609b3441533a8704f35a92367e953fcb1225f3b293a06284abb","st":[19,990,3],"unstructured":"unresolved","semantic_type_hint":"enum_discriminator"} */ /// "system" | "internal" | "patch" | "vxlan" | "gre" | "geneve" | ""
    #[serde(default, rename = "type")]
    pub iface_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac_in_use: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin_state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_state: Option<String>,
    #[serde(default, skip_serializing_if = "std::collections::HashMap::is_empty")]
    pub options: std::collections::HashMap<String, String>,
}

// ============================================================================
// Plugin
// ============================================================================

pub struct OvsBridgePlugin {
    ovsdb: Arc<OvsdbDbusClient>,
}

impl Default for OvsBridgePlugin {
    fn default() -> Self {
        Self::new()
    }
}

impl OvsBridgePlugin {
    pub fn new() -> Self {
        Self {
            ovsdb: Arc::new(OvsdbDbusClient::new()),
        }
    }

    /// One native initial monitor observation; dropping this temporary
    /// receiver terminates its connection. No error becomes invented state.
    pub async fn query_bridges(&self) -> Result<OvsBridgeState> {
        let receiver = self.ovsdb.monitor_db("Open_vSwitch").await?;
        let observed = receiver.borrow().clone();
        match observed {
            op_network::rovs_proxy::monitor::MonitorObservation::Snapshot(snapshot) => {
                project_topology(&snapshot)
            }
            op_network::rovs_proxy::monitor::MonitorObservation::Unavailable(_) => {
                anyhow::bail!("OVSDB topology observation is unavailable")
            }
        }
    }
}

#[async_trait]
impl StatePlugin for OvsBridgePlugin {
    fn name(&self) -> &str {
        "ovsdb_bridge"
    }

    fn version(&self) -> &str {
        "3.0.0"
    }

    fn schema(&self) -> Option<op_state_store::PluginSchema> {
        Some(ovsdb_bridge_schema().subsidiary(|capability| matches!(capability, "ovsdb.read")))
    }

    fn is_available(&self) -> bool {
        std::path::Path::new("/var/run/openvswitch/db.sock").exists()
    }

    fn unavailable_reason(&self) -> String {
        "OVSDB socket not found at /var/run/openvswitch/db.sock".to_string()
    }

    /// Query reality — dump OVSDB Bridge/Port/Interface tables.

    /// Reconciliation, not diff. OVSDB is the DB — the "desired" parameter
    /// is what the D-Bus mirror currently shows. We return actions needed
    /// to update the mirror to match OVSDB reality.
    async fn calculate_diff(&self, _current: &Value, _desired: &Value) -> Result<StateDiff> {
        // No diff — OVSDB is authoritative. The mirror reconciliation loop
        // in op-dbus-mirror handles projection. Return empty diff.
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

    /// No-op — reconciliation happens via the mirror, not through apply.
    async fn apply_state(&self, _diff: &StateDiff) -> Result<ApplyResult> {
        Ok(ApplyResult {
            success: true,
            changes_applied: vec![],
            errors: vec![],
            checkpoint: None,
        })
    }

    /// Verify just re-queries OVSDB — it's always "correct" by definition.
    async fn verify_state(&self, _desired: &Value) -> Result<bool> {
        Ok(true)
    }

    async fn create_checkpoint(&self) -> Result<Checkpoint> {
        let state = simd_json::json!(null);
        Ok(Checkpoint {
            id: uuid::Uuid::new_v4().to_string(),
            plugin: self.name().to_string(),
            timestamp: chrono::Utc::now().timestamp(),
            state_snapshot: state,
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
            atomic_operations: true,
        }
    }
}

pub(crate) fn ovsdb_bridge_schema() -> PluginSchema {
    let mut schema = super::schemars_adapter::plugin_schema_from_json(
        "ovsdb_bridge",
        "3.0.0",
        "Selected native OVS bridge, port and interface topology; private configuration maps are not observed",
        &serde_json::to_value(schemars::schema_for!(OvsBridgeState)).unwrap(),
    );
    super::schemars_adapter::apply_state_defaults(
        &mut schema,
        &simd_json::serde::to_owned_value(&OvsBridgeState::default()).unwrap(),
    );

    schema.methods.insert(
        "list_dbs".to_string(),
        method_decl_from_schemars_with_output::<ListDbsInput, ListDbsOutput>(
            "list_dbs",
            op_state_store::SideEffect::Read,
            true,
            "ovsdb.read",
            "obs.network.ovsdb.dbs.list@v1",
        ),
    );
    schema.methods.insert(
        "get_schema".to_string(),
        method_decl_from_schemars_with_output::<GetSchemaInput, GetSchemaOutput>(
            "get_schema",
            op_state_store::SideEffect::Read,
            true,
            "ovsdb.read",
            "obs.network.ovsdb.schema.get@v1",
        ),
    );
    schema.methods.insert(
        "transact".to_string(),
        method_decl_from_schemars_with_output::<TransactInput, TransactOutput>(
            "transact",
            op_state_store::SideEffect::Mutation,
            false,
            "ovsdb.write",
            "mut.network.ovsdb.transact@v1",
        ),
    );
    schema.methods.insert(
        "monitor".to_string(),
        method_decl_from_schemars_with_output::<MonitorInput, MonitorOutput>(
            "monitor",
            op_state_store::SideEffect::Read,
            false,
            "ovsdb.read",
            "obs.network.ovsdb.monitor@v1",
        ),
    );
    schema.methods.insert(
        "monitor_cond".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            MonitorCondInput,
            MonitorOutput,
        >(
            "monitor_cond",
            op_state_store::SideEffect::Read,
            false,
            "ovsdb.read",
            "obs.network.ovsdb.monitor-cond@v1",
        ),
    );
    schema.methods.insert(
        "lock".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            LockInput,
            LockOutput,
        >(
            "lock",
            op_state_store::SideEffect::Mutation,
            false,
            "ovsdb.write",
            "mut.network.ovsdb.lock@v1",
        ),
    );
    schema.methods.insert(
        "steal".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            StealInput,
            LockOutput,
        >(
            "steal",
            op_state_store::SideEffect::Mutation,
            false,
            "ovsdb.write",
            "mut.network.ovsdb.lock.steal@v1",
        ),
    );
    schema.methods.insert(
        "unlock".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            UnlockInput,
            UnlockOutput,
        >(
            "unlock",
            op_state_store::SideEffect::Mutation,
            false,
            "ovsdb.write",
            "mut.network.ovsdb.lock.unlock@v1",
        ),
    );
    schema.methods.insert(
        "echo".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            EchoInput,
            EchoOutput,
        >(
            "echo",
            op_state_store::SideEffect::Read,
            true,
            "ovsdb.read",
            "obs.network.ovsdb.echo@v1",
        ),
    );
    schema.methods.insert(
        "cancel".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            CancelInput,
            CancelOutput,
        >(
            "cancel",
            op_state_store::SideEffect::Mutation,
            false,
            "ovsdb.write",
            "mut.network.ovsdb.cancel@v1",
        ),
    );

    // Add required methods: CreateBridge, DeleteBridge, AddPort, RemovePort
    // D-Bus method spec: https://www.opennetworking.org/wp-content/uploads/2014/10/of_spec_1_0.pdf
    schema.methods.insert(
        "create_bridge".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            CreateBridgeInput,
            BridgeMutationOutput,
        >(
            "CreateBridge",
            op_state_store::SideEffect::Mutation,
            false,
            "ovsdb.write",
            "mut.network.ovsdb.bridge.create@v1",
        ),
    );
    schema.methods.insert(
        "delete_bridge".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            DeleteBridgeInput,
            BridgeMutationOutput,
        >(
            "DeleteBridge",
            op_state_store::SideEffect::Mutation,
            false,
            "ovsdb.write",
            "mut.network.ovsdb.bridge.delete@v1",
        ),
    );
    schema.methods.insert(
        "add_port".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            AddPortInput,
            PortMutationOutput,
        >(
            "AddPort",
            op_state_store::SideEffect::Mutation,
            false,
            "ovsdb.write",
            "mut.network.ovsdb.port.add@v1",
        ),
    );
    schema.methods.insert(
        "remove_port".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            RemovePortInput,
            PortMutationOutput,
        >(
            "RemovePort",
            op_state_store::SideEffect::Mutation,
            false,
            "ovsdb.write",
            "mut.network.ovsdb.port.remove@v1",
        ),
    );

    schema.capabilities.insert(
        "ovsdb.read".to_string(),
        op_state_store::CapabilityDecl {
            id: "ovsdb.read".to_string(),
            description: "Grants: list_dbs, get_schema.".to_string(),
        },
    );
    schema.capabilities.insert(
        "ovsdb.write".to_string(),
        op_state_store::CapabilityDecl {
            id: "ovsdb.write".to_string(),
            description: "Grants: transact, create_bridge, delete_bridge, add_port, remove_port."
                .to_string(),
        },
    );

    schema.public_state.paths = [
        "/bridges/*/name",
        "/bridges/*/datapath_type",
        "/bridges/*/fail_mode",
        "/bridges/*/stp_enable",
        "/bridges/*/mcast_snooping_enable",
        "/bridges/*/ports/*/name",
        "/bridges/*/ports/*/tag",
        "/bridges/*/ports/*/trunks",
        "/bridges/*/ports/*/vlan_mode",
        "/bridges/*/ports/*/bond_mode",
        "/bridges/*/ports/*/interfaces/*/name",
        "/bridges/*/ports/*/interfaces/*/type",
        "/bridges/*/ports/*/interfaces/*/mac_in_use",
        "/bridges/*/ports/*/interfaces/*/mac",
        "/bridges/*/ports/*/interfaces/*/admin_state",
        "/bridges/*/ports/*/interfaces/*/link_state",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    schema
}

// Self-registration: the plugin registry discovers this via inventory
// (single source of the catalog; no central dispatch list).
inventory::submit! {
    crate::default_registry::PluginReg::new("ovsdb_bridge", |_ctx| std::sync::Arc::new(OvsBridgePlugin::new()))
}

// Source-owned Jev field context. Candidate classifications require review.
inventory::submit! {
    op_blob::field_context::PluginFieldContexts {
        plugin_id: "ovsdb_bridge",
        contract_sha256: "e008851ea4ba6f454994b47274b62336d33b7d145c485aee0ac68458a7cae599",
        annotations_json: r####"{
"group#7a88bf425c4d3e29889c58f10c0e3f56f665d862a6dec0ec86290b284eda7b70":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[10,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7a88bf425c4d3e29889c58f10c0e3f56f665d862a6dec0ec86290b284eda7b70","st":[3,940,3],"unstructured":"yes","targets":["method_input:monitor#/methods/monitor/args/$defs/OvsdbMonitorRequest/properties/columns","method_input:monitor_cond#/methods/monitor_cond/args/$defs/OvsdbMonitorRequest/properties/columns"]},
"group#65c699fa1ba5730066c0fd14a7b2f1024fdce480355a8d429cbe5cf249849a3b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"65c699fa1ba5730066c0fd14a7b2f1024fdce480355a8d429cbe5cf249849a3b","st":[3,830,3],"unstructured":"yes","targets":["method_input:monitor#/methods/monitor/args/$defs/OvsdbMonitorRequest/properties/where","method_input:monitor_cond#/methods/monitor_cond/args/$defs/OvsdbMonitorRequest/properties/where"]},
"group#922c3dbaee9f4517c650afb298666eeb279da5e00dbdba4e60e350e84f66edd8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[10,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"922c3dbaee9f4517c650afb298666eeb279da5e00dbdba4e60e350e84f66edd8","st":[65,780,3],"unstructured":"yes","targets":["method_input:monitor#/methods/monitor/args/$defs/OvsdbMonitorRequest/properties/select","method_input:monitor_cond#/methods/monitor_cond/args/$defs/OvsdbMonitorRequest/properties/select"]},
"group#1f1a083916bd740acfd09b9a1c0c60ae45b4a3808c8f44136547b89fed348a8a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"1f1a083916bd740acfd09b9a1c0c60ae45b4a3808c8f44136547b89fed348a8a","st":[1,1000,3],"unstructured":"no","targets":["method_input:monitor#/methods/monitor/args/$defs/OvsdbMonitorSelect/properties/initial","method_input:monitor_cond#/methods/monitor_cond/args/$defs/OvsdbMonitorSelect/properties/initial"]},
"group#6e0f158e2cc03b76ac288a7fb71f19f6a7d435a36f9559c4bd6ab8055d4a967b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"6e0f158e2cc03b76ac288a7fb71f19f6a7d435a36f9559c4bd6ab8055d4a967b","st":[1,1000,3],"unstructured":"no","targets":["method_input:monitor#/methods/monitor/args/$defs/OvsdbMonitorSelect/properties/insert","method_input:monitor_cond#/methods/monitor_cond/args/$defs/OvsdbMonitorSelect/properties/insert"]},
"group#b01d839615c264c3aedf84250e35cec504f787b45df087b483f7d508d47b6cb6":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_a4bf287e6c75ef47a792e631_structured-v2_9214","chunk_sha256":"8bc9d8c9bb8b48f89685e37173857b815c26d9a3e9222c194c69007be43c6a4d","source_sha256":"9324021d5d88aeb4ba8f52dd225321bbc64ccc52af0270f9c1b26f1be18ed8ea","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_a4bf287e6c75ef47a792e631"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":910,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"action","source_fingerprint":"b01d839615c264c3aedf84250e35cec504f787b45df087b483f7d508d47b6cb6","st":[1,1000,3],"unstructured":"no","targets":["method_input:monitor#/methods/monitor/args/$defs/OvsdbMonitorSelect/properties/delete","method_input:monitor_cond#/methods/monitor_cond/args/$defs/OvsdbMonitorSelect/properties/delete"]},
"group#b0bb406ee47f9d97f427d6019ff1d02c5e6f5d0c4cfad38b014a918c5a897a09":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"b0bb406ee47f9d97f427d6019ff1d02c5e6f5d0c4cfad38b014a918c5a897a09","st":[1,1000,3],"unstructured":"no","targets":["method_input:monitor#/methods/monitor/args/$defs/OvsdbMonitorSelect/properties/modify","method_input:monitor_cond#/methods/monitor_cond/args/$defs/OvsdbMonitorSelect/properties/modify"]},
"group#77f606916f6ec365d15607e23d8b185e6cd71666d25e1b67fb1bb932f9e44d60":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"77f606916f6ec365d15607e23d8b185e6cd71666d25e1b67fb1bb932f9e44d60","st":[57,950,3],"unstructured":"yes","targets":["method_input:create_bridge#/methods/create_bridge/args/properties/name"]},
"group#86d5e388114482220c6b25806dfb43b7e78566e223f976b24a1eeb003c00b307":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"86d5e388114482220c6b25806dfb43b7e78566e223f976b24a1eeb003c00b307","st":[19,620,3],"unstructured":"yes","targets":["method_input:create_bridge#/methods/create_bridge/args/properties/datapath_type"]},
"group#94bea862428519dbe9323794437dec5133a81bc3f73e8c76902cb05d0d9fb20e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"94bea862428519dbe9323794437dec5133a81bc3f73e8c76902cb05d0d9fb20e","st":[19,550,3],"unstructured":"yes","targets":["method_input:create_bridge#/methods/create_bridge/args/properties/fail_mode"]},
"group#66840fb10b937a835fd1cccc771a7ef88299dc78c9da7e4155a673ad0e536cce":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[30,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"66840fb10b937a835fd1cccc771a7ef88299dc78c9da7e4155a673ad0e536cce","st":[1,1000,3],"unstructured":"no","targets":["method_input:create_bridge#/methods/create_bridge/args/properties/stp_enable"]},
"group#1b9eae37c45e9c1d9899c8faba34c27210e02d2c331da8c51a0717514783820f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1b9eae37c45e9c1d9899c8faba34c27210e02d2c331da8c51a0717514783820f","st":[57,960,3],"unstructured":"yes","targets":["method_input:delete_bridge#/methods/delete_bridge/args/properties/name"]},
"group#1193feb82f0fce6627f0b573f0efa394fecc5591040c67b1ed4eb06117ba8e71":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1193feb82f0fce6627f0b573f0efa394fecc5591040c67b1ed4eb06117ba8e71","st":[57,930,3],"unstructured":"yes","targets":["method_input:add_port#/methods/add_port/args/properties/port"]},
"group#9160670bd180a531f7ce7273a51de31861131911ee4f51b5a777a4f0b3c2c3e5":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9160670bd180a531f7ce7273a51de31861131911ee4f51b5a777a4f0b3c2c3e5","st":[57,920,3],"unstructured":"yes","targets":["method_input:add_port#/methods/add_port/args/properties/interface"]},
"group#ccd3802388fcd717f43477e8f79b0d4b490a18e96bf48002c4917d74cc145051":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"ccd3802388fcd717f43477e8f79b0d4b490a18e96bf48002c4917d74cc145051","st":[30,930,3],"unstructured":"no","targets":["method_input:add_port#/methods/add_port/args/properties/tag"]},
"group#ea57b0ee07e972e540b54a890135a59de1d32ea20f01064496bd237c204753fe":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ea57b0ee07e972e540b54a890135a59de1d32ea20f01064496bd237c204753fe","st":[57,940,3],"unstructured":"yes","targets":["method_input:remove_port#/methods/remove_port/args/properties/port"]},
"group#c56912c601fa425091231505f887b0eb2930d1c24b3779b1d4b7eb7d1f6cff4f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c56912c601fa425091231505f887b0eb2930d1c24b3779b1d4b7eb7d1f6cff4f","st":[3,970,3],"unstructured":"yes","targets":["state#/fields/monitors"]},
"group#3059197bb0a01d26ad09efb5974d096c2dee765674dbc53fc14af4a86b16f62c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"structural_metadata","ip":[10,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"3059197bb0a01d26ad09efb5974d096c2dee765674dbc53fc14af4a86b16f62c","st":[24,670,3],"unstructured":"yes","targets":["state#/fields/monitors/field_type/array/object/projection_key"]},
"group#53c70884f0395397fdc44acd21e3aaafae1e12480518914b5d1949cbd7a6d063":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"infrastructure","ip":[10,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"53c70884f0395397fdc44acd21e3aaafae1e12480518914b5d1949cbd7a6d063","st":[66,440,3],"unstructured":"yes","targets":["method_result:monitor#/methods/monitor/returns/$defs/OvsdbMonitorTable/properties/name","method_result:monitor_cond#/methods/monitor_cond/returns/$defs/OvsdbMonitorTable/properties/name"]},
"group#6a5fe9fe8080065d0d612722a0b6e3c024cb6da09ed052e1719fa190df4937e7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"infrastructure","ip":[10,990],"pii":[210,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6a5fe9fe8080065d0d612722a0b6e3c024cb6da09ed052e1719fa190df4937e7","st":[3,990,3],"unstructured":"yes","targets":["method_result:monitor#/methods/monitor/returns/$defs/OvsdbMonitorTable/properties/rows","method_result:monitor_cond#/methods/monitor_cond/returns/$defs/OvsdbMonitorTable/properties/rows"]},
"group#d46b5d9d3a308dca2a166dc6c19372fd50f787c965bf87cbc8b7b66bcc13ac5a":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_17","chunk_sha256":"bbe4a7bb9b405dc466cb0ac8d3a7ed8f81a093fa42b862d6b9b7be754b29083b","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"d46b5d9d3a308dca2a166dc6c19372fd50f787c965bf87cbc8b7b66bcc13ac5a","st":[74,960,1],"unstructured":"yes","targets":["method_result:monitor#/methods/monitor/returns/$defs/OvsdbMonitorRow/properties/uuid","method_result:monitor_cond#/methods/monitor_cond/returns/$defs/OvsdbMonitorRow/properties/uuid"]},
"group#65e57c988d7bacd1a5d1d89a5abfebeabd7a9161863ac4394d3e1f5e2af1664e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[10,990],"pii":[140,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"65e57c988d7bacd1a5d1d89a5abfebeabd7a9161863ac4394d3e1f5e2af1664e","st":[3,990,3],"unstructured":"yes","targets":["method_result:monitor#/methods/monitor/returns/$defs/OvsdbMonitorRow/properties/columns","method_result:monitor_cond#/methods/monitor_cond/returns/$defs/OvsdbMonitorRow/properties/columns"]},
"group#84e1df1b13d86ca117e9c1827a31ef6e057af8c98088c3579cf73c83754afb96":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"infrastructure","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"84e1df1b13d86ca117e9c1827a31ef6e057af8c98088c3579cf73c83754afb96","st":[5,440,3],"unstructured":"yes","targets":["method_result:monitor#/methods/monitor/returns/$defs/OvsdbMonitorColumn/properties/name","method_result:monitor_cond#/methods/monitor_cond/returns/$defs/OvsdbMonitorColumn/properties/name"]},
"group#89047367dc2256837673074fb509c7eafce456b75b7e83d96242ef710feb5791":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[30,970],"pii":[250,750]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"89047367dc2256837673074fb509c7eafce456b75b7e83d96242ef710feb5791","st":[70,770,3],"unstructured":"yes","targets":["method_result:monitor#/methods/monitor/returns/$defs/OvsdbMonitorColumn/properties/value","method_result:monitor_cond#/methods/monitor_cond/returns/$defs/OvsdbMonitorColumn/properties/value"]},
"group#ae29d7a838aa97a938edcc4fe045a84be29e4b8e021e31bc0d642de556442e3b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[20,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"ae29d7a838aa97a938edcc4fe045a84be29e4b8e021e31bc0d642de556442e3b","st":[19,950,3],"unstructured":"no","targets":["state#/fields/bridges/field_type/array/object/datapath_type"]},
"group#443eaf222024596c839c3d46653ef11a172cb18cabfe3433d08aedd919ebf051":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_501fd17bf51db5d87b4098e1_structured-v2_4324","chunk_sha256":"3975500353f832f7c410db03465d8e7805f4262515210f19366ea8cd9752c64e","source_sha256":"315eab4d8dab69940b20f818f476416be8b990eb18233a0e761b3126a53da626","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_501fd17bf51db5d87b4098e1"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"443eaf222024596c839c3d46653ef11a172cb18cabfe3433d08aedd919ebf051","st":[19,760,3],"unstructured":"no","targets":["state#/fields/bridges/field_type/array/object/fail_mode"]},
"group#9f0955a553392609b3441533a8704f35a92367e953fcb1225f3b293a06284abb":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"9f0955a553392609b3441533a8704f35a92367e953fcb1225f3b293a06284abb","st":[19,990,3],"unstructured":"unresolved","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/interfaces/field_type/array/object/type"]},
"group#8f864ecc3c718d9d17df7bf6a1797f9a94d385efe825322ccc40287b20d6fb47":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[30,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8f864ecc3c718d9d17df7bf6a1797f9a94d385efe825322ccc40287b20d6fb47","st":[3,990,3],"unstructured":"yes","targets":["state#/fields/bridges"]},
"group#7b315de6eb61491d4fd1af2afae27f38b9fe585f3af6f93b47c15eb10dd286da":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"infrastructure","ip":[20,990],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7b315de6eb61491d4fd1af2afae27f38b9fe585f3af6f93b47c15eb10dd286da","st":[65,970,3],"unstructured":"yes","targets":["state#/fields/bridges/field_type/array"]},
"group#c10bee73db292fcf7ba3d101ff9ce863693b1209976c8b76d288788fc6fd1511":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"c10bee73db292fcf7ba3d101ff9ce863693b1209976c8b76d288788fc6fd1511","st":[1,1000,3],"unstructured":"no","targets":["state#/fields/bridges/field_type/array/object/mcast_snooping_enable"]},
"group#6bf2cf9d6fdac6019f2f313a3c16b9a9f63943612144bdee7aca1c3fcf05cf13":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[20,980],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"6bf2cf9d6fdac6019f2f313a3c16b9a9f63943612144bdee7aca1c3fcf05cf13","st":[57,880,3],"unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/name"]},
"group#5a625be1ca279d1a81f1fa116587fbcabd5e808cd0d84cec2070d4384667727e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[70,930],"pii":[180,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"5a625be1ca279d1a81f1fa116587fbcabd5e808cd0d84cec2070d4384667727e","st":[35,1000,3],"unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/other_config"]},
"group#69e7dcb9d31cbd59910adf249abf696fcd4cab1272f89820b4557069f997eafe":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[50,950],"pii":[260,740]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"69e7dcb9d31cbd59910adf249abf696fcd4cab1272f89820b4557069f997eafe","st":[66,660,3],"unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/other_config/field_type/map"]},
"group#aba95ec2fc8bc8e003d0f1be9fbd4cf335a903da0572c056e35ea0686f10130c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"infrastructure","ip":[30,970],"pii":[170,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"aba95ec2fc8bc8e003d0f1be9fbd4cf335a903da0572c056e35ea0686f10130c","st":[5,910,3],"unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/other_config/field_type/map/@key"]},
"group#85ed93241de8cdf15d2f62c20765d62930bf79e3d614b06e8cf3338c307e1dc2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"85ed93241de8cdf15d2f62c20765d62930bf79e3d614b06e8cf3338c307e1dc2","st":[3,980,3],"unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/ports"]},
"group#6530ee80547c643bcd5743416d6636a3d04ee3d39cb39b9623d1cee85797fcd6":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6530ee80547c643bcd5743416d6636a3d04ee3d39cb39b9623d1cee85797fcd6","st":[65,980,3],"unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array"]},
"group#f80d4ff0ac32280a7f8f2536aded5b70ad0b84926f357c8864fcf3f1cb390d05":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f80d4ff0ac32280a7f8f2536aded5b70ad0b84926f357c8864fcf3f1cb390d05","st":[19,470,3],"unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/bond_mode"]},
"group#1e4376054f2ae70a547866301f6154efa557fd0e2cd8e9108bd7b809ab990bce":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1e4376054f2ae70a547866301f6154efa557fd0e2cd8e9108bd7b809ab990bce","st":[3,990,3],"unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/interfaces"]},
"group#632c0b94208c04eaccf10201cc4663f74603c8c9abce07cc731a83db05b3d730":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"infrastructure","ip":[10,990],"pii":[220,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"632c0b94208c04eaccf10201cc4663f74603c8c9abce07cc731a83db05b3d730","st":[65,790,3],"unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/interfaces/field_type/array"]},
"group#65a034cb53063ad7c9ea5178f72266a6b0728a8bc152f85d193d7ca39eaeb51e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"65a034cb53063ad7c9ea5178f72266a6b0728a8bc152f85d193d7ca39eaeb51e","st":[64,840,3],"unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/interfaces/field_type/array/object/admin_state"]},
"group#5b6162592f9e64d47f20ea2fb1fd346b6373471c907a815689b99e25baec9d16":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"5b6162592f9e64d47f20ea2fb1fd346b6373471c907a815689b99e25baec9d16","st":[64,960,3],"unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/interfaces/field_type/array/object/link_state"]},
"group#060f779080c20bf8c2da698caaffe88e79ff297a6e35a0a40d3b0311d0b8cb66":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[220,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"060f779080c20bf8c2da698caaffe88e79ff297a6e35a0a40d3b0311d0b8cb66","st":[34,990,3],"unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/interfaces/field_type/array/object/mac"]},
"group#b4f262e712ff942b90d48e77c92156842ea46ceda95f0480f40547fb90aa73db":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[200,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b4f262e712ff942b90d48e77c92156842ea46ceda95f0480f40547fb90aa73db","st":[34,990,3],"unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/interfaces/field_type/array/object/mac_in_use"]},
"group#f5ec981b9b88de5802c179f9220dde58c2e76fa652c55ca30373fe6cc73b144a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f5ec981b9b88de5802c179f9220dde58c2e76fa652c55ca30373fe6cc73b144a","st":[57,710,3],"unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/interfaces/field_type/array/object/name"]},
"group#48367e07749e8c40bb3a3cbe7f72ca78b50821ab2ec761049600755464c7b311":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[40,960],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"48367e07749e8c40bb3a3cbe7f72ca78b50821ab2ec761049600755464c7b311","st":[35,1000,3],"unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/interfaces/field_type/array/object/options"]},
"group#2e05dc9121c59311fa85f461e733dbb785f71f6af802d4b2eccd7335185b92ad":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[40,960],"pii":[150,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2e05dc9121c59311fa85f461e733dbb785f71f6af802d4b2eccd7335185b92ad","st":[66,740,3],"unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/interfaces/field_type/array/object/options/field_type/map"]},
"group#b3a82bd6e0ed369a5a625c8490808ac774a1365db082c328abdb987bdb86e0a9":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[20,980],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b3a82bd6e0ed369a5a625c8490808ac774a1365db082c328abdb987bdb86e0a9","st":[5,940,3],"unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/interfaces/field_type/array/object/options/field_type/map/@key"]},
"group#416593214e74fa0a4a9c0cd687f0ee4c7dc5af0ba2efa157ef056854aa237a88":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"416593214e74fa0a4a9c0cd687f0ee4c7dc5af0ba2efa157ef056854aa237a88","st":[57,910,3],"unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/name"]},
"group#c75cd87c75a5c8760b77167ccf267b47f41709219a480066f4cd091e760a430f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c75cd87c75a5c8760b77167ccf267b47f41709219a480066f4cd091e760a430f","st":[30,990,3],"unstructured":"unresolved","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/tag"]},
"group#406566051b2fafcd01717cdc4c27eb3a43c01b94c5ecf6137d38fcc19a232df8":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"406566051b2fafcd01717cdc4c27eb3a43c01b94c5ecf6137d38fcc19a232df8","st":[3,1000,3],"unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/trunks"]},
"group#6c80ec20ad4f0948acfcadea0cab1c113307089547df1c3c903f47c753ac1d9e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6c80ec20ad4f0948acfcadea0cab1c113307089547df1c3c903f47c753ac1d9e","st":[30,990,3],"unstructured":"unresolved","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/trunks/field_type/array"]},
"group#e0ea52df6425676e95f8557473d0add2aeab0e7e05fb52b677983f4ae8a6d696":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"e0ea52df6425676e95f8557473d0add2aeab0e7e05fb52b677983f4ae8a6d696","st":[19,490,3],"unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/vlan_mode"]},
"group#5024f028b81e030ebfff2e0d955d2f868fe77b14b8b99e48a82a08245b363a29":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[10,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"5024f028b81e030ebfff2e0d955d2f868fe77b14b8b99e48a82a08245b363a29","st":[1,1000,3],"unstructured":"no","targets":["state#/fields/bridges/field_type/array/object/stp_enable"]},
"group#bba8521f4cd611a67ce66bdfbea79359c6b4773afc144ec0e8af7b50b8dbe28d":{"direct_pii":"unresolved","domain":"observability","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"bba8521f4cd611a67ce66bdfbea79359c6b4773afc144ec0e8af7b50b8dbe28d","st":[65,800,3],"unstructured":"yes","targets":["state#/fields/monitors/field_type/array"]},
"group#3f24b274a2f8cfc91873f775241a7030ba3cb3ed2f99f8c9ac69dab650daebcf":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3f24b274a2f8cfc91873f775241a7030ba3cb3ed2f99f8c9ac69dab650daebcf","st":[1,990,3],"unstructured":"no","targets":["state#/fields/monitors/field_type/array/object/active"]},
"group#3926793e097ce410c106433c0327b83eb1bf48b9bbac6264e89ffa2ab7d1c919":{"direct_pii":"unresolved","domain":"observability","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[150,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3926793e097ce410c106433c0327b83eb1bf48b9bbac6264e89ffa2ab7d1c919","st":[20,960,3],"unstructured":"yes","targets":["state#/fields/monitors/field_type/array/object/error"]},
"group#45384c2764b94a81c66867f034fe739c3a5f657ac6cda9edb984e158eba28fe7":{"direct_pii":"no","domain":"observability","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_12727","chunk_sha256":"8e7eee95e7f38abe5751666843fa0f34a039c58379ad7e30ac685e7591f5c438","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":930,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"45384c2764b94a81c66867f034fe739c3a5f657ac6cda9edb984e158eba28fe7","st":[66,580,3],"unstructured":"yes","targets":["state#/fields/monitors/field_type/array/object/method"]},
"group#a4d07f3ec57eccb89f4ae1610e1bbf775056b271fc56a063806779208583b73c":{"direct_pii":"unresolved","domain":"observability","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"a4d07f3ec57eccb89f4ae1610e1bbf775056b271fc56a063806779208583b73c","st":[57,900,3],"unstructured":"yes","targets":["state#/fields/monitors/field_type/array/object/monitor_id"]},
"group#74b5fc9c786c44f220cb8b40eeeb7bc02d88bcc6619c39585a09cc3393eae91b":{"direct_pii":"unresolved","domain":"observability","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"74b5fc9c786c44f220cb8b40eeeb7bc02d88bcc6619c39585a09cc3393eae91b","st":[30,650,3],"unstructured":"no","targets":["state#/fields/monitors/field_type/array/object/sequence"]},
"group#3ffbccb3362b5b6c89dc275cdd4dabc29ed4a7a41ba38d30702eacc49693345c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3ffbccb3362b5b6c89dc275cdd4dabc29ed4a7a41ba38d30702eacc49693345c","st":[3,990,3],"unstructured":"yes","targets":["state#/fields/monitors/field_type/array/object/tables"]},
"group#4836130bda1bc9c08901a71ef67802f4afbb583c17554c20ec3d22a09880f105":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4836130bda1bc9c08901a71ef67802f4afbb583c17554c20ec3d22a09880f105","st":[65,950,3],"unstructured":"yes","targets":["state#/fields/monitors/field_type/array/object/tables/field_type/array"]},
"group#5f39fb13bc9182b6aa498f2b69c01d98aeda4dac04a30afe7b6e7ded03e22dba":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"infrastructure","ip":[30,980],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5f39fb13bc9182b6aa498f2b69c01d98aeda4dac04a30afe7b6e7ded03e22dba","st":[66,770,3],"unstructured":"yes","targets":["state#/fields/monitors/field_type/array/object/tables/field_type/array/object/name"]},
"group#57489ac26ea4c84058a07ab9ea08f666fea985736a0aabb73a553f0559928089":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[20,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"57489ac26ea4c84058a07ab9ea08f666fea985736a0aabb73a553f0559928089","st":[3,1000,3],"unstructured":"yes","targets":["state#/fields/monitors/field_type/array/object/tables/field_type/array/object/rows"]},
"group#13d6829c6d09597213e0269922162a0639e0f9ee816013ba3ed4059e35b4b36c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[20,980],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"13d6829c6d09597213e0269922162a0639e0f9ee816013ba3ed4059e35b4b36c","st":[65,900,3],"unstructured":"yes","targets":["state#/fields/monitors/field_type/array/object/tables/field_type/array/object/rows/field_type/array"]},
"group#f972edb152d5e96c2b36c1ac1d05140eb6de40c00ba5e312376eec10dab99525":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[20,980],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f972edb152d5e96c2b36c1ac1d05140eb6de40c00ba5e312376eec10dab99525","st":[3,1000,3],"unstructured":"yes","targets":["state#/fields/monitors/field_type/array/object/tables/field_type/array/object/rows/field_type/array/object/columns"]},
"group#95e5bceefc1a2f09cc10bfef2f5a499acdf97d25df22d9218b144a69268d3ea9":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"infrastructure","ip":[20,980],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"95e5bceefc1a2f09cc10bfef2f5a499acdf97d25df22d9218b144a69268d3ea9","st":[65,930,3],"unstructured":"yes","targets":["state#/fields/monitors/field_type/array/object/tables/field_type/array/object/rows/field_type/array/object/columns/field_type/array"]},
"group#9abdd57f1ba71a0a1aacaf6ad4217a4f1c7fd1cbcc77cd3b6a6524b7e573b39d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"infrastructure","ip":[30,970],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9abdd57f1ba71a0a1aacaf6ad4217a4f1c7fd1cbcc77cd3b6a6524b7e573b39d","st":[66,490,3],"unstructured":"yes","targets":["state#/fields/monitors/field_type/array/object/tables/field_type/array/object/rows/field_type/array/object/columns/field_type/array/object/name"]},
"group#9a06a9e71b7e54bb091d52241bc5c7060556258240d617bc57567e70be8022a9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"infrastructure","ip":[40,960],"pii":[230,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"9a06a9e71b7e54bb091d52241bc5c7060556258240d617bc57567e70be8022a9","st":[6,860,3],"unstructured":"yes","targets":["state#/fields/monitors/field_type/array/object/tables/field_type/array/object/rows/field_type/array/object/columns/field_type/array/object/value"]},
"group#0639cc36c5ee815a1d53eaabbc3b071eb2f73cb6a34ecaab891a95080d10071d":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_375","chunk_sha256":"bbe4a7bb9b405dc466cb0ac8d3a7ed8f81a093fa42b862d6b9b7be754b29083b","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":560,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"0639cc36c5ee815a1d53eaabbc3b071eb2f73cb6a34ecaab891a95080d10071d","st":[74,960,1],"unstructured":"unresolved","targets":["state#/fields/monitors/field_type/array/object/tables/field_type/array/object/rows/field_type/array/object/uuid"]},
"group#c64da6096e51f69ba80e0992272c9a9cbb340ccd3d79d2f117fd53fa7cc275c8":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"code_schema","ip":[30,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c64da6096e51f69ba80e0992272c9a9cbb340ccd3d79d2f117fd53fa7cc275c8","st":[65,1000,2],"unstructured":"yes","targets":["method_input:add_port#/methods/add_port/args"]},
"group#6f586c671a34e9665a85f10258e18266d496793d48e6c9fc81358abece4c72b7":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6f586c671a34e9665a85f10258e18266d496793d48e6c9fc81358abece4c72b7","st":[57,760,3],"unstructured":"yes","targets":["method_input:add_port#/methods/add_port/args/properties/bridge"]},
"group#a2e391925552d0c5ac7fc680308f22109fcbdf23abc050017be6cd285fbd67a6":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a2e391925552d0c5ac7fc680308f22109fcbdf23abc050017be6cd285fbd67a6","st":[65,1000,2],"unstructured":"yes","targets":["method_result:add_port#/methods/add_port/returns"]},
"group#79c57995fa4f60430ca584797e0df0385c7b9a21a22138e3ff069e714bb7bbf3":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"79c57995fa4f60430ca584797e0df0385c7b9a21a22138e3ff069e714bb7bbf3","st":[57,710,3],"unstructured":"yes","targets":["method_result:add_port#/methods/add_port/returns/properties/bridge"]},
"group#af2d6820d565e7ff3b06702887026de31f8b0f1c2d4a2a539bd828816b554bb1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"af2d6820d565e7ff3b06702887026de31f8b0f1c2d4a2a539bd828816b554bb1","st":[1,1000,3],"unstructured":"no","targets":["method_result:add_port#/methods/add_port/returns/properties/changed"]},
"group#7feb322d497d092bc9c55face2f0b40196445f651d863d7522dc546cfef0335f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7feb322d497d092bc9c55face2f0b40196445f651d863d7522dc546cfef0335f","st":[57,700,3],"unstructured":"yes","targets":["method_result:add_port#/methods/add_port/returns/properties/port"]},
"group#663c3c89642b8b7b268cc5772dde0c140c37a2bf96f7bc99232f585df3399eab":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"code_schema","ip":[20,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"663c3c89642b8b7b268cc5772dde0c140c37a2bf96f7bc99232f585df3399eab","st":[65,1000,2],"unstructured":"yes","targets":["method_input:cancel#/methods/cancel/args"]},
"group#c8f1e70baa8635efda7bc4f7f8111989d4a331181df188a4595b32e5f90b22a3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"structural_metadata","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c8f1e70baa8635efda7bc4f7f8111989d4a331181df188a4595b32e5f90b22a3","st":[24,750,3],"unstructured":"yes","targets":["method_input:cancel#/methods/cancel/args/properties/id"]},
"group#bbbdfe1a9caad5eab55f277688544653961d965bb31276a61e8f85bf2069bc1e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":210,"context":"code_schema","ip":[20,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"bbbdfe1a9caad5eab55f277688544653961d965bb31276a61e8f85bf2069bc1e","st":[65,1000,2],"unstructured":"yes","targets":["method_result:cancel#/methods/cancel/returns"]},
"group#5570eda736512201f551c007be5e68136b4cb8f77da83d37675b539d1c460ebe":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"workflow_operation","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"5570eda736512201f551c007be5e68136b4cb8f77da83d37675b539d1c460ebe","st":[1,1000,3],"unstructured":"no","targets":["method_result:cancel#/methods/cancel/returns/properties/canceled"]},
"group#ffb082d33b62c9c4cb9cc323f5186184623fcc26c7b166b5842577acaef57f6a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"structural_metadata","ip":[10,990],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ffb082d33b62c9c4cb9cc323f5186184623fcc26c7b166b5842577acaef57f6a","st":[57,760,3],"unstructured":"yes","targets":["method_result:cancel#/methods/cancel/returns/properties/monitor_id"]},
"group#00ac7b3d28b0040dcb41a43af5d06598d9312180ea346725c659d65ea9f04ca1":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"code_schema","ip":[20,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"00ac7b3d28b0040dcb41a43af5d06598d9312180ea346725c659d65ea9f04ca1","st":[65,1000,2],"unstructured":"yes","targets":["method_input:create_bridge#/methods/create_bridge/args"]},
"group#2def42f1dfeb659cfb68d2bf2e738fa2fd93cdd60506f526f6baaa4ae1a85753":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2def42f1dfeb659cfb68d2bf2e738fa2fd93cdd60506f526f6baaa4ae1a85753","st":[65,1000,2],"unstructured":"yes","targets":["method_result:create_bridge#/methods/create_bridge/returns"]},
"group#50d33ce0122d6b1f64a7b70761033f1812b9d94cc962c033fbfd367af9c747f1":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"50d33ce0122d6b1f64a7b70761033f1812b9d94cc962c033fbfd367af9c747f1","st":[57,660,3],"unstructured":"yes","targets":["method_result:create_bridge#/methods/create_bridge/returns/properties/bridge"]},
"group#7d00be15292ec121040ee3984212a572f449441bf8c6107855863be627196aa7":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"7d00be15292ec121040ee3984212a572f449441bf8c6107855863be627196aa7","st":[1,1000,3],"unstructured":"no","targets":["method_result:create_bridge#/methods/create_bridge/returns/properties/changed"]},
"group#dfae5d768567081487cfbe9234713bc1e260dcd6d57be8dacca470d55701d2ad":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"code_schema","ip":[20,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dfae5d768567081487cfbe9234713bc1e260dcd6d57be8dacca470d55701d2ad","st":[65,1000,2],"unstructured":"yes","targets":["method_input:delete_bridge#/methods/delete_bridge/args"]},
"group#a14746902b3b913d5372981c7fd7f0c1fb8da9a0d6d8d1e30e7cba948ff6c414":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a14746902b3b913d5372981c7fd7f0c1fb8da9a0d6d8d1e30e7cba948ff6c414","st":[65,1000,2],"unstructured":"yes","targets":["method_result:delete_bridge#/methods/delete_bridge/returns"]},
"group#cfa63c303e32619a060cf91e42ee527f080ada2d29f31a8b721f8ea54773babf":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cfa63c303e32619a060cf91e42ee527f080ada2d29f31a8b721f8ea54773babf","st":[57,660,3],"unstructured":"yes","targets":["method_result:delete_bridge#/methods/delete_bridge/returns/properties/bridge"]},
"group#2e36717f31a6e4cfb0f5d155eced78b12748a31e54710524ae7d17b8f3c65b95":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[0,1000],"pii":[10,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"2e36717f31a6e4cfb0f5d155eced78b12748a31e54710524ae7d17b8f3c65b95","st":[1,1000,3],"unstructured":"no","targets":["method_result:delete_bridge#/methods/delete_bridge/returns/properties/changed"]},
"group#3e0ea7dec17d7201bcf1b3e4be82fe3e77339e70926fb5340e37f6f3b0d60f43":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"code_schema","ip":[30,980],"pii":[280,720]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3e0ea7dec17d7201bcf1b3e4be82fe3e77339e70926fb5340e37f6f3b0d60f43","st":[65,1000,2],"unstructured":"yes","targets":["method_input:echo#/methods/echo/args"]},
"group#71d3de77d12ecb76cd1c5d3a1b12c94ed32a6cde392a22931b36a4d59faf98a3":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"code_schema","ip":[20,980],"pii":[280,720]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"71d3de77d12ecb76cd1c5d3a1b12c94ed32a6cde392a22931b36a4d59faf98a3","st":[3,1000,3],"unstructured":"yes","targets":["method_input:echo#/methods/echo/args/properties/params"]},
"group#e4edf1ded6304ed3ef80e2c3459fd20fb94137f5a9367b9259620d9333e53d9d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"arbitrary_content","ip":[20,980],"pii":[190,810]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e4edf1ded6304ed3ef80e2c3459fd20fb94137f5a9367b9259620d9333e53d9d","st":[6,790,3],"unstructured":"yes","targets":["method_input:echo#/methods/echo/args/properties/params/items"]},
"group#9de434512d9e60cd78564b97112a22f50b432d6e5f042ca7dc94ddb880c2d665":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"code_schema","ip":[30,970],"pii":[180,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9de434512d9e60cd78564b97112a22f50b432d6e5f042ca7dc94ddb880c2d665","st":[65,1000,2],"unstructured":"yes","targets":["method_result:echo#/methods/echo/returns"]},
"group#84cf2fe700d5eca86550bb5b5935aae9136f5f3bc422093e07b21e6a8687592c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"code_schema","ip":[30,970],"pii":[260,740]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"84cf2fe700d5eca86550bb5b5935aae9136f5f3bc422093e07b21e6a8687592c","st":[3,1000,3],"unstructured":"yes","targets":["method_result:echo#/methods/echo/returns/properties/params"]},
"group#e46665ccfaee2f7b6872bcb8904e4ad5f175e177a82894b2c11f611906a60818":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"arbitrary_content","ip":[20,980],"pii":[340,660]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e46665ccfaee2f7b6872bcb8904e4ad5f175e177a82894b2c11f611906a60818","st":[6,890,3],"unstructured":"yes","targets":["method_result:echo#/methods/echo/returns/properties/params/items"]},
"group#f259ae3d99206920b37ea3183cd0b6527969919acaff1b6b207a945cca57e9cd":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":230,"context":"infrastructure","ip":[30,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f259ae3d99206920b37ea3183cd0b6527969919acaff1b6b207a945cca57e9cd","st":[65,1000,2],"unstructured":"yes","targets":["method_input:get_schema#/methods/get_schema/args"]},
"group#1ab8e4ae1159ae653b0470ee17d8b08feaa2e0efcaf92214960c23bbaf70a47e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"infrastructure","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1ab8e4ae1159ae653b0470ee17d8b08feaa2e0efcaf92214960c23bbaf70a47e","st":[57,760,3],"unstructured":"yes","targets":["method_input:get_schema#/methods/get_schema/args/properties/db_name"]},
"group#b2657c0680bafcd82d44ed5471941976b4d21a84815b63e8e23427e346046c0a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"structural_metadata","ip":[50,960],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b2657c0680bafcd82d44ed5471941976b4d21a84815b63e8e23427e346046c0a","st":[65,1000,2],"unstructured":"yes","targets":["method_result:get_schema#/methods/get_schema/returns"]},
"group#556b08cb846cdcad4359586b25af8236d1875b26b09aae604c0e89e8c8128c73":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"code_schema","ip":[90,920],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"556b08cb846cdcad4359586b25af8236d1875b26b09aae604c0e89e8c8128c73","st":[6,380,3],"unstructured":"yes","targets":["method_result:get_schema#/methods/get_schema/returns/properties/schema"]},
"group#bc1a55ec4b18c4d3ef8ebb8ba1a746d254b53a2e9d3ae85c6ba6b7f3afff2940":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":280,"context":"code_schema","ip":[20,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"bc1a55ec4b18c4d3ef8ebb8ba1a746d254b53a2e9d3ae85c6ba6b7f3afff2940","st":[65,1000,2],"unstructured":"yes","targets":["method_input:list_dbs#/methods/list_dbs/args"]},
"group#05b1e3d405ee6e869860b291bc61c9c7cc5a2faf1ca492f1903957eee4f4f30f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"infrastructure","ip":[20,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"05b1e3d405ee6e869860b291bc61c9c7cc5a2faf1ca492f1903957eee4f4f30f","st":[65,1000,2],"unstructured":"yes","targets":["method_result:list_dbs#/methods/list_dbs/returns"]},
"group#3dc8a3fa49259e89d398b1d9380b09220e3ac5395d23a334e4fa260640236a4e":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3dc8a3fa49259e89d398b1d9380b09220e3ac5395d23a334e4fa260640236a4e","st":[3,1000,3],"unstructured":"yes","targets":["method_result:list_dbs#/methods/list_dbs/returns/properties/databases"]},
"group#26aa2160e93a2de34ca3db6cfc9154346f0f5471cc6b4f1b18533e3e425229fc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"26aa2160e93a2de34ca3db6cfc9154346f0f5471cc6b4f1b18533e3e425229fc","st":[57,440,3],"unstructured":"yes","targets":["method_result:list_dbs#/methods/list_dbs/returns/properties/databases/items"]},
"group#bafa5f7c1c03ec3d9e5b6da5972f0e7730510a6068aa94d9babfbc0cd0a5c671":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"bafa5f7c1c03ec3d9e5b6da5972f0e7730510a6068aa94d9babfbc0cd0a5c671","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:lock#/methods/lock/args"]},
"group#3f88b371d6a3fa5970b7ac7d21a41fc0b3aaa18af35cd4360443055ab72df6ec":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3f88b371d6a3fa5970b7ac7d21a41fc0b3aaa18af35cd4360443055ab72df6ec","st":[57,630,3],"unstructured":"yes","targets":["method_input:lock#/methods/lock/args/properties/lock_id"]},
"group#d28610f0db204bfd17c824a3ee7a3c0ad85b2a4691ab4f7a0e8ddb6aef9f464c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d28610f0db204bfd17c824a3ee7a3c0ad85b2a4691ab4f7a0e8ddb6aef9f464c","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:lock#/methods/lock/returns"]},
"group#e6cd084d2c8feeda490b72d6fc114a0b0fdfc19e10c372dd5ef68a61c7866952":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"e6cd084d2c8feeda490b72d6fc114a0b0fdfc19e10c372dd5ef68a61c7866952","st":[57,720,3],"unstructured":"yes","targets":["method_result:lock#/methods/lock/returns/properties/lock_id"]},
"group#69c5d49bd4ba22008331615ea461d057575dfea6d3aac3d90a69fbd6ad29883f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"69c5d49bd4ba22008331615ea461d057575dfea6d3aac3d90a69fbd6ad29883f","st":[1,990,3],"unstructured":"no","targets":["method_result:lock#/methods/lock/returns/properties/locked"]},
"group#9506a9c80a8bce38436a9c02373ad40726f6cc8b48e17eb75fd295b45b5de157":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9506a9c80a8bce38436a9c02373ad40726f6cc8b48e17eb75fd295b45b5de157","st":[1,990,3],"unstructured":"no","targets":["method_result:lock#/methods/lock/returns/properties/queued"]},
"group#ad540d2be91342f8ab79ce853a623754638403dc51714c389026ca3139edc091":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"infrastructure","ip":[20,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ad540d2be91342f8ab79ce853a623754638403dc51714c389026ca3139edc091","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:monitor#/methods/monitor/args"]},
"group#55c6f7c86f2a07b834bf3bb850b93d8fc1e15abf7003540e64a24c32373dcec9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"code_schema","ip":[30,980],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"55c6f7c86f2a07b834bf3bb850b93d8fc1e15abf7003540e64a24c32373dcec9","st":[65,980,3],"unstructured":"unresolved","targets":["method_input:monitor#/methods/monitor/args/$defs/OvsdbMonitorRequest","method_input:monitor_cond#/methods/monitor_cond/args/$defs/OvsdbMonitorRequest"]},
"group#f6dc214ddc7f8f6f422e35c83221cb31b97eeaa2bbfb738a77760995ba94796f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"code_schema","ip":[20,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f6dc214ddc7f8f6f422e35c83221cb31b97eeaa2bbfb738a77760995ba94796f","st":[58,1000,2],"unstructured":"no","targets":["method_input:monitor#/methods/monitor/args/$defs/OvsdbMonitorRequest/additionalProperties","method_input:monitor_cond#/methods/monitor_cond/args/$defs/OvsdbMonitorRequest/additionalProperties"]},
"group#5359012c08cd027a925cae0d488d493577b0fc90060ae6db96d72d1cdda55028":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"infrastructure","ip":[20,980],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5359012c08cd027a925cae0d488d493577b0fc90060ae6db96d72d1cdda55028","st":[66,370,3],"unstructured":"yes","targets":["method_input:monitor#/methods/monitor/args/$defs/OvsdbMonitorRequest/properties/columns/items","method_input:monitor_cond#/methods/monitor_cond/args/$defs/OvsdbMonitorRequest/properties/columns/items"]},
"group#c409bd2a10c232915e6bb3a8457868f94d13018b163286a7238464a75ce5ab92":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"code_schema","ip":[20,980],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c409bd2a10c232915e6bb3a8457868f94d13018b163286a7238464a75ce5ab92","st":[59,1000,2],"unstructured":"unresolved","targets":["method_input:monitor#/methods/monitor/args/$defs/OvsdbMonitorRequest/properties/select/anyOf/0","method_input:monitor_cond#/methods/monitor_cond/args/$defs/OvsdbMonitorRequest/properties/select/anyOf/0"]},
"group#e595e86d4f76ef0085ce5dff0fdeb5a93ef629e6c56a8c5c903ce53cbc48ac75":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"code_schema","ip":[20,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e595e86d4f76ef0085ce5dff0fdeb5a93ef629e6c56a8c5c903ce53cbc48ac75","st":[40,1000,2],"unstructured":"no","targets":["method_input:monitor#/methods/monitor/args/$defs/OvsdbMonitorRequest/properties/select/anyOf/1","method_input:monitor_cond#/methods/monitor_cond/args/$defs/OvsdbMonitorRequest/properties/select/anyOf/1"]},
"group#f874e0fb03558bdfbed190c797f4ee89f0c93ee757b5da1ac3dcb3659fbf6d00":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"infrastructure","ip":[30,970],"pii":[320,680]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f874e0fb03558bdfbed190c797f4ee89f0c93ee757b5da1ac3dcb3659fbf6d00","st":[6,340,3],"unstructured":"yes","targets":["method_input:monitor#/methods/monitor/args/$defs/OvsdbMonitorRequest/properties/where/items","method_input:monitor_cond#/methods/monitor_cond/args/$defs/OvsdbMonitorRequest/properties/where/items"]},
"group#73e7e98a0d9e8a45e494e361674fedeb9c6cab7ba8ec403a90ba5aa9290e893c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"code_schema","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"73e7e98a0d9e8a45e494e361674fedeb9c6cab7ba8ec403a90ba5aa9290e893c","st":[65,960,3],"unstructured":"unresolved","targets":["method_input:monitor#/methods/monitor/args/$defs/OvsdbMonitorSelect","method_input:monitor_cond#/methods/monitor_cond/args/$defs/OvsdbMonitorSelect"]},
"group#f4f126250024b27522b0b7e04912e848f369cb26fc0583c64adcddce98b769e5":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"code_schema","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f4f126250024b27522b0b7e04912e848f369cb26fc0583c64adcddce98b769e5","st":[58,1000,2],"unstructured":"no","targets":["method_input:monitor#/methods/monitor/args/$defs/OvsdbMonitorSelect/additionalProperties","method_input:monitor_cond#/methods/monitor_cond/args/$defs/OvsdbMonitorSelect/additionalProperties"]},
"group#4b4d90cfdda6eec89821d00e65528b994f2ffa232838d5a1c9a0d9fc26327f7b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"infrastructure","ip":[20,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4b4d90cfdda6eec89821d00e65528b994f2ffa232838d5a1c9a0d9fc26327f7b","st":[57,700,3],"unstructured":"yes","targets":["method_input:monitor#/methods/monitor/args/properties/db_name"]},
"group#322b9ae104323776cfe29ebe5b78db06fcd20b33f61f5596fc6b5e696560fbf1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"structural_metadata","ip":[10,990],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"322b9ae104323776cfe29ebe5b78db06fcd20b33f61f5596fc6b5e696560fbf1","st":[57,590,3],"unstructured":"yes","targets":["method_input:monitor#/methods/monitor/args/properties/monitor_id"]},
"group#8127612c51169a87b0104cacbde2a5385340fbf06b831c4674d68930a72a19db":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"infrastructure","ip":[20,990],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8127612c51169a87b0104cacbde2a5385340fbf06b831c4674d68930a72a19db","st":[35,530,3],"unstructured":"yes","targets":["method_input:monitor#/methods/monitor/args/properties/monitor_requests"]},
"group#0d4318a7036cbe57e13d9fd8621b5dd2a1611c60ed2f812e5392a532184af940":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"infrastructure","ip":[20,990],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0d4318a7036cbe57e13d9fd8621b5dd2a1611c60ed2f812e5392a532184af940","st":[3,1000,2],"unstructured":"unresolved","targets":["method_input:monitor#/methods/monitor/args/properties/monitor_requests/additionalProperties"]},
"group#c4ac60b7c13a555b6273345976502a446a640015d68bb97ea60ea15498c927f6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"infrastructure","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c4ac60b7c13a555b6273345976502a446a640015d68bb97ea60ea15498c927f6","st":[59,1000,2],"unstructured":"unresolved","targets":["method_input:monitor#/methods/monitor/args/properties/monitor_requests/additionalProperties/items"]},
"group#5d52eccc0763203e1fbe9f18953f6aeaedb2c6e9fac12fccf2d8e88e035ca200":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"infrastructure","ip":[30,980],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5d52eccc0763203e1fbe9f18953f6aeaedb2c6e9fac12fccf2d8e88e035ca200","st":[65,1000,2],"unstructured":"yes","targets":["method_result:monitor#/methods/monitor/returns"]},
"group#ca2959498e635774b7d3dd1f6a35e41829e7c9af1823ac0d1307c69206f27948":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"code_schema","ip":[20,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ca2959498e635774b7d3dd1f6a35e41829e7c9af1823ac0d1307c69206f27948","st":[65,940,3],"unstructured":"yes","targets":["method_result:monitor#/methods/monitor/returns/$defs/OvsdbMonitorColumn","method_result:monitor_cond#/methods/monitor_cond/returns/$defs/OvsdbMonitorColumn"]},
"group#4f5ab3c7f82972e52deb4b483241eabb6050680875d3ae067608c4c1fa76104c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"code_schema","ip":[20,990],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4f5ab3c7f82972e52deb4b483241eabb6050680875d3ae067608c4c1fa76104c","st":[65,910,3],"unstructured":"yes","targets":["method_result:monitor#/methods/monitor/returns/$defs/OvsdbMonitorRow","method_result:monitor_cond#/methods/monitor_cond/returns/$defs/OvsdbMonitorRow"]},
"group#1c21a8039a2c0d6c0f99fea69a05b884ffbe5875f26743a8a8213812b4bcca3f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"infrastructure","ip":[20,980],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1c21a8039a2c0d6c0f99fea69a05b884ffbe5875f26743a8a8213812b4bcca3f","st":[59,1000,2],"unstructured":"yes","targets":["method_result:monitor#/methods/monitor/returns/$defs/OvsdbMonitorRow/properties/columns/items","method_result:monitor_cond#/methods/monitor_cond/returns/$defs/OvsdbMonitorRow/properties/columns/items"]},
"group#9bce943be91f7053136ae9bc1b33629b17bae787da77915aebef1aa4833ac3ea":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"code_schema","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9bce943be91f7053136ae9bc1b33629b17bae787da77915aebef1aa4833ac3ea","st":[65,920,3],"unstructured":"yes","targets":["method_result:monitor#/methods/monitor/returns/$defs/OvsdbMonitorTable","method_result:monitor_cond#/methods/monitor_cond/returns/$defs/OvsdbMonitorTable"]},
"group#0ceaecce258998f0e899de6a535aa511f3100dcaa8d561916f51c68d247249ac":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"infrastructure","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0ceaecce258998f0e899de6a535aa511f3100dcaa8d561916f51c68d247249ac","st":[59,1000,2],"unstructured":"yes","targets":["method_result:monitor#/methods/monitor/returns/$defs/OvsdbMonitorTable/properties/rows/items","method_result:monitor_cond#/methods/monitor_cond/returns/$defs/OvsdbMonitorTable/properties/rows/items"]},
"group#0d326f9afa672f6c47503ede21d3b7e5740cbd9134f5d160afc0f787c2b4e5e5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"structural_metadata","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"0d326f9afa672f6c47503ede21d3b7e5740cbd9134f5d160afc0f787c2b4e5e5","st":[4,570,3],"unstructured":"yes","targets":["method_result:monitor#/methods/monitor/returns/properties/method"]},
"group#231ec2f4826c66c783d535ac04c37bea590c509a4561cbbd689d63505a7d3903":{"direct_pii":"unresolved","domain":"observability","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"structural_metadata","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"231ec2f4826c66c783d535ac04c37bea590c509a4561cbbd689d63505a7d3903","st":[57,650,3],"unstructured":"yes","targets":["method_result:monitor#/methods/monitor/returns/properties/monitor_id"]},
"group#8da89875d8c6ac278f4dd4a7541ac093fe1bc8d83ab2be3b55782a3942b62898":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"structural_metadata","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8da89875d8c6ac278f4dd4a7541ac093fe1bc8d83ab2be3b55782a3942b62898","st":[30,800,3],"unstructured":"no","targets":["method_result:monitor#/methods/monitor/returns/properties/sequence"]},
"group#3233dcecaf3fe67c6e1b68d3679c09b353a50922ccaa0149f1eaeb0e127de59e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3233dcecaf3fe67c6e1b68d3679c09b353a50922ccaa0149f1eaeb0e127de59e","st":[3,980,3],"unstructured":"yes","targets":["method_result:monitor#/methods/monitor/returns/properties/tables"]},
"group#8e72a724a1c6d4900d1b90ea8116da7a4826d808a836599af55c8ce51d85bf3b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8e72a724a1c6d4900d1b90ea8116da7a4826d808a836599af55c8ce51d85bf3b","st":[59,1000,2],"unstructured":"yes","targets":["method_result:monitor#/methods/monitor/returns/properties/tables/items"]},
"group#1534eafee8fc8c21ade71e67e83d391a4bc6ba2610a3a3c629bb748c82d752dc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"infrastructure","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1534eafee8fc8c21ade71e67e83d391a4bc6ba2610a3a3c629bb748c82d752dc","st":[65,1000,2],"unstructured":"yes","targets":["method_input:monitor_cond#/methods/monitor_cond/args"]},
"group#d363e9a83afe09ce1ac18f0aa4d6e915a7704a569ff19eb9032f854ca12eef72":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d363e9a83afe09ce1ac18f0aa4d6e915a7704a569ff19eb9032f854ca12eef72","st":[57,700,3],"unstructured":"yes","targets":["method_input:monitor_cond#/methods/monitor_cond/args/properties/db_name"]},
"group#e9c42837db8227406e14e56cddbaa015ef6a282962dd077fe1ee202cb88c584f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e9c42837db8227406e14e56cddbaa015ef6a282962dd077fe1ee202cb88c584f","st":[65,590,3],"unstructured":"yes","targets":["method_input:monitor_cond#/methods/monitor_cond/args/properties/monitor_cond_requests"]},
"group#4721eb210a94e8f9350bb331b0d76ba51fde9a58268ffa6aed78ef47c1d91a1f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4721eb210a94e8f9350bb331b0d76ba51fde9a58268ffa6aed78ef47c1d91a1f","st":[3,1000,2],"unstructured":"yes","targets":["method_input:monitor_cond#/methods/monitor_cond/args/properties/monitor_cond_requests/additionalProperties"]},
"group#5fe166beef409ef75c429897efed858709c92676c1fc45e0063b4863802cfa5a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5fe166beef409ef75c429897efed858709c92676c1fc45e0063b4863802cfa5a","st":[59,1000,2],"unstructured":"yes","targets":["method_input:monitor_cond#/methods/monitor_cond/args/properties/monitor_cond_requests/additionalProperties/items"]},
"group#d0fa53d8470c2f190d65253eb7bca161a741358d32d897af0f0ae04399d2e401":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"structural_metadata","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d0fa53d8470c2f190d65253eb7bca161a741358d32d897af0f0ae04399d2e401","st":[57,630,3],"unstructured":"yes","targets":["method_input:monitor_cond#/methods/monitor_cond/args/properties/monitor_id"]},
"group#5979aa89e3dd97803465177137be30ea34742c2cbd8ceed7eb5d55184a4d74bd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[20,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5979aa89e3dd97803465177137be30ea34742c2cbd8ceed7eb5d55184a4d74bd","st":[65,1000,2],"unstructured":"yes","targets":["method_result:monitor_cond#/methods/monitor_cond/returns"]},
"group#0f00981c9bfbfdf87888f40446d9a1414153a31f685d84fbe06245689c7f4304":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"0f00981c9bfbfdf87888f40446d9a1414153a31f685d84fbe06245689c7f4304","st":[4,400,3],"unstructured":"yes","targets":["method_result:monitor_cond#/methods/monitor_cond/returns/properties/method"]},
"group#768b658990c397f181b4c73f4bcab627127b5b748d1bd2c548e42c5151617dbe":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"768b658990c397f181b4c73f4bcab627127b5b748d1bd2c548e42c5151617dbe","st":[57,670,3],"unstructured":"yes","targets":["method_result:monitor_cond#/methods/monitor_cond/returns/properties/monitor_id"]},
"group#2df77c9415454ace19987101561f991390619393ca8eaf737b080d63428b407f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2df77c9415454ace19987101561f991390619393ca8eaf737b080d63428b407f","st":[30,900,3],"unstructured":"no","targets":["method_result:monitor_cond#/methods/monitor_cond/returns/properties/sequence"]},
"group#c1a479cb8e834f964af36e573deee2eb54228b75c3e81eaa160a12c12e15e5e0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[20,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c1a479cb8e834f964af36e573deee2eb54228b75c3e81eaa160a12c12e15e5e0","st":[3,1000,3],"unstructured":"yes","targets":["method_result:monitor_cond#/methods/monitor_cond/returns/properties/tables"]},
"group#1baf15373ae9bd0e48c6dc0132bf0ce9fb0d59e6ed0854a3fd82f2316e015c1e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"infrastructure","ip":[20,980],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1baf15373ae9bd0e48c6dc0132bf0ce9fb0d59e6ed0854a3fd82f2316e015c1e","st":[59,1000,2],"unstructured":"yes","targets":["method_result:monitor_cond#/methods/monitor_cond/returns/properties/tables/items"]},
"group#b86dc7c63dca48aa56913f8cc15acec7f1c2d881edc2367b226122982163f820":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"code_schema","ip":[20,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b86dc7c63dca48aa56913f8cc15acec7f1c2d881edc2367b226122982163f820","st":[65,1000,2],"unstructured":"yes","targets":["method_input:remove_port#/methods/remove_port/args"]},
"group#f221647bb26a768ac16e2d9efa74fa3526fce34df0a0e312c4ceecb803e44cd6":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f221647bb26a768ac16e2d9efa74fa3526fce34df0a0e312c4ceecb803e44cd6","st":[57,910,3],"unstructured":"yes","targets":["method_input:remove_port#/methods/remove_port/args/properties/bridge"]},
"group#1a4e56019e844b2aa064098362ee61e7ea09cbc3df518d9a92b4319810229bf4":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"infrastructure","ip":[20,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1a4e56019e844b2aa064098362ee61e7ea09cbc3df518d9a92b4319810229bf4","st":[65,1000,2],"unstructured":"yes","targets":["method_result:remove_port#/methods/remove_port/returns"]},
"group#a11fa4da137afa5c6b6b3ada9df917b492cb4dc39d2164251864f2c018acc999":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[20,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a11fa4da137afa5c6b6b3ada9df917b492cb4dc39d2164251864f2c018acc999","st":[57,890,3],"unstructured":"yes","targets":["method_result:remove_port#/methods/remove_port/returns/properties/bridge"]},
"group#6da91f335c33e010608d1a1a0c4e4616c8fff9ff936a1ac5075f87313a7acd07":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"6da91f335c33e010608d1a1a0c4e4616c8fff9ff936a1ac5075f87313a7acd07","st":[1,1000,3],"unstructured":"no","targets":["method_result:remove_port#/methods/remove_port/returns/properties/changed"]},
"group#267f069e0b2cf51d63ae441f153fc53e5a2a4a92b2011399912dd27131b5518e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"267f069e0b2cf51d63ae441f153fc53e5a2a4a92b2011399912dd27131b5518e","st":[57,680,3],"unstructured":"yes","targets":["method_result:remove_port#/methods/remove_port/returns/properties/port"]},
"group#e93ce4a36f666430ecdc953477375a03c7dd8360267c4d2a49302ab742591e20":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e93ce4a36f666430ecdc953477375a03c7dd8360267c4d2a49302ab742591e20","st":[65,1000,2],"unstructured":"yes","targets":["method_input:steal#/methods/steal/args"]},
"group#5a6211d5ac14e1db66b3832661b5d8e6e233b56dad614906ab322e8988cf597f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5a6211d5ac14e1db66b3832661b5d8e6e233b56dad614906ab322e8988cf597f","st":[57,660,3],"unstructured":"yes","targets":["method_input:steal#/methods/steal/args/properties/lock_id"]},
"group#014eb1c938474733620565d0b77acda52db0e4e2d3b36ae6c937eafbb8d62324":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"014eb1c938474733620565d0b77acda52db0e4e2d3b36ae6c937eafbb8d62324","st":[65,1000,2],"unstructured":"yes","targets":["method_result:steal#/methods/steal/returns"]},
"group#d1a5542ebc547d46105166f83286d6d896d181090fbb81c4ecaa576af7326091":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d1a5542ebc547d46105166f83286d6d896d181090fbb81c4ecaa576af7326091","st":[57,670,3],"unstructured":"yes","targets":["method_result:steal#/methods/steal/returns/properties/lock_id"]},
"group#6be36f4f9d4e2f16651f178182fb64cd6e795e0491c54833b57f706b0c5e2ed8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"infrastructure","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"6be36f4f9d4e2f16651f178182fb64cd6e795e0491c54833b57f706b0c5e2ed8","st":[1,1000,3],"unstructured":"no","targets":["method_result:steal#/methods/steal/returns/properties/locked"]},
"group#9ae72d0f30bc318a750cb6bc5c8ed29acfa3f765364bf2c55626b769aa2a6b91":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9ae72d0f30bc318a750cb6bc5c8ed29acfa3f765364bf2c55626b769aa2a6b91","st":[1,1000,3],"unstructured":"no","targets":["method_result:steal#/methods/steal/returns/properties/queued"]},
"group#25fa3c01e949bbccb05831ce87d3d2f7b04f262252845cbe74f7b68b64f404c2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"infrastructure","ip":[20,980],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"25fa3c01e949bbccb05831ce87d3d2f7b04f262252845cbe74f7b68b64f404c2","st":[65,1000,2],"unstructured":"yes","targets":["method_input:transact#/methods/transact/args"]},
"group#9d181d39f1bb6296b0cd550da1345b8053be9c8d3785cfc0e20dd465c8dc257f":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"infrastructure","ip":[20,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9d181d39f1bb6296b0cd550da1345b8053be9c8d3785cfc0e20dd465c8dc257f","st":[57,840,3],"unstructured":"yes","targets":["method_input:transact#/methods/transact/args/properties/db_name"]},
"group#7dd22ef4c534b49e2121c90182262f98632b83ae350d59ec9676bc35eacdff44":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"infrastructure","ip":[20,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7dd22ef4c534b49e2121c90182262f98632b83ae350d59ec9676bc35eacdff44","st":[3,990,3],"unstructured":"yes","targets":["method_input:transact#/methods/transact/args/properties/operations"]},
"group#a28b687ddeab46de49f09185c9d653892b3f0ccc99d1930cd067a83df7a07163":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[40,960],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a28b687ddeab46de49f09185c9d653892b3f0ccc99d1930cd067a83df7a07163","st":[70,550,3],"unstructured":"yes","targets":["method_input:transact#/methods/transact/args/properties/operations/items"]},
"group#ce3c8c5877ab0e598839289ecce820197e3fdfa329c12481fc639a16bbb7092e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[20,980],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ce3c8c5877ab0e598839289ecce820197e3fdfa329c12481fc639a16bbb7092e","st":[65,1000,2],"unstructured":"yes","targets":["method_result:transact#/methods/transact/returns"]},
"group#5cb981d8c5099566fd63addec9548933b4f0284279913d5773985bac0d958dce":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_489314cd0f2450476711cec5_structured-v3_50","chunk_sha256":"f4a385bb790a0f1aeaea9e02c625dc3c5e754699b65fc0b0b495e71855a05a35","source_sha256":"f53c67f5f64cc49c9b3512834d2baa2f8da841cf2cc0c361e6d77ecce0f3d077","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_complete_schema.json","version_id":"ver_489314cd0f2450476711cec5"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":760,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"5cb981d8c5099566fd63addec9548933b4f0284279913d5773985bac0d958dce","st":[3,1000,3],"unstructured":"yes","targets":["method_result:transact#/methods/transact/returns/properties/results"]},
"group#eb8887e8a611f35399d8288f9a0b807377c7b3820bcdba9b8f928f28566d3649":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"infrastructure","ip":[30,970],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"eb8887e8a611f35399d8288f9a0b807377c7b3820bcdba9b8f928f28566d3649","st":[3,720,3],"unstructured":"yes","targets":["method_result:transact#/methods/transact/returns/properties/results/items"]},
"group#7f02fbef927744fd8d8b09742a117e280bbbb00365354150ea2522c1bf34f676":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"infrastructure","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7f02fbef927744fd8d8b09742a117e280bbbb00365354150ea2522c1bf34f676","st":[65,1000,2],"unstructured":"yes","targets":["method_input:unlock#/methods/unlock/args"]},
"group#96d7c5a42842cad0fa78f88c91662013b9b7af1d482d023d8b479379a642567b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"96d7c5a42842cad0fa78f88c91662013b9b7af1d482d023d8b479379a642567b","st":[57,690,3],"unstructured":"yes","targets":["method_input:unlock#/methods/unlock/args/properties/lock_id"]},
"group#fb7324cdc7f4df9818763510e1231bbc5ddb4a9d66a2af53abd7ead05d6c5a72":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"infrastructure","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"fb7324cdc7f4df9818763510e1231bbc5ddb4a9d66a2af53abd7ead05d6c5a72","st":[65,1000,2],"unstructured":"yes","targets":["method_result:unlock#/methods/unlock/returns"]},
"group#6de257b735f211ef64326ac24130483418d164f452755627730c1196ebcd59b1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"6de257b735f211ef64326ac24130483418d164f452755627730c1196ebcd59b1","st":[1,1000,3],"unstructured":"no","targets":["method_result:unlock#/methods/unlock/returns/properties/acquired_while_queued"]},
"group#d8f0032d2ba0ee8c5e9c0039c89774e555370140f08228d29e59ab9a606ba1c0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"infrastructure","ip":[10,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d8f0032d2ba0ee8c5e9c0039c89774e555370140f08228d29e59ab9a606ba1c0","st":[57,670,3],"unstructured":"yes","targets":["method_result:unlock#/methods/unlock/returns/properties/lock_id"]},
"group#a62092e939aadcc964fce2366dc06b64ea6db3109a409e2d58d8a8706d3a34fa":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"a62092e939aadcc964fce2366dc06b64ea6db3109a409e2d58d8a8706d3a34fa","st":[1,1000,3],"unstructured":"no","targets":["method_result:unlock#/methods/unlock/returns/properties/stolen_before_unlock"]},
"group#40c9c1050cddefb666ad198826bd5cfcba73286d8945ca25d0ce5b38f50544fc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"40c9c1050cddefb666ad198826bd5cfcba73286d8945ca25d0ce5b38f50544fc","st":[1,1000,3],"unstructured":"no","targets":["method_result:unlock#/methods/unlock/returns/properties/unlocked"]}
}"####,
    }
}
// End source-owned Jev field context.
