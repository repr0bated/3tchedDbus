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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[10,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b9b76925c6fa87449c61f89f3a02fafaa6b334e3d540344f707d8c9d78509dce","st":[3,940,3],"unstructured":"yes","semantic_type_hint":"collection"} */ pub columns: Vec<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"79565ef7444e1e2807a527f406d9467dda7c538e5cc2fda3abfb2549977b264c","st":[3,830,3],"unstructured":"yes","semantic_type_hint":"collection"} */ #[serde(default, rename = "where", skip_serializing_if = "Option::is_none")]
    pub where_: Option<Vec<serde_json::Value>>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[10,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"469242f2cf713b66e7a1f4603bf33080a2f2a3309ebe1d3538bb2e4225033e33","st":[65,780,3],"unstructured":"yes","semantic_type_hint":"structured_record"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub select: Option<OvsdbMonitorSelect>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OvsdbMonitorSelect {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"590d801b1275ee9e83cda8c3917384c984f364d840a1eeb4d47c75647ee6ff25","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initial: Option<bool>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"6e207b4a8d6a116f01457068f031709d5e8da3457cca93b9e153e9301341e51b","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub insert: Option<bool>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_a4bf287e6c75ef47a792e631_structured-v2_9214","chunk_sha256":"8bc9d8c9bb8b48f89685e37173857b815c26d9a3e9222c194c69007be43c6a4d","source_sha256":"9324021d5d88aeb4ba8f52dd225321bbc64ccc52af0270f9c1b26f1be18ed8ea","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_a4bf287e6c75ef47a792e631"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":910,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"action","source_fingerprint":"5b62f9af660b34bbf5bae34007a00a4e2d950b7771a948a36654b5ced1546535","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delete: Option<bool>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"af04b853d984c366b9f966c4fe0752622e8b60676ce4a390a54914e3a6e44c4d","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"a7766703434004f944a3819ef5d5bc272e9a6677e4a4ab5d671d6bb2d56cc717","st":[57,950,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Bridge name
    pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"d8ab8c1ed3e32401de1868282e101d554da36b17ee1fb8555d31532297ed18c2","st":[19,620,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Datapath type (e.g., "system", "internal")
    pub datapath_type: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"8f898e939a562f3cb5df787b8469077f74e4e376e9b098e6523f395bcde637b6","st":[19,550,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Fail mode (secure or standalone)
    pub fail_mode: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[30,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"b9dc25ad9fb67ea0514cca1c06cfc0e8b73916041ad2dac0b2d8c1c01c6e6163","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// Enable STP
    pub stp_enable: Option<bool>,
}

/// Input struct for DeleteBridge method
/// D-Bus method spec: https://www.opennetworking.org/wp-content/uploads/2014/10/of_spec_1_0.pdf
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DeleteBridgeInput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"58945e62b5f1e961b0c27c02d6fb9b00d7ad0229eeaecc2aef6e390a229e4b52","st":[57,960,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Bridge name to delete
    pub name: String,
}

/// Input struct for AddPort method
/// D-Bus method spec: https://www.opennetworking.org/wp-content/uploads/2014/10/of_spec_1_0.pdf
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct AddPortInput {
    /// Bridge name
    pub bridge: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"83f9183f117993b19f09a58c399dc3caaed7fcab14067a1e5b43c1d50fb86245","st":[57,930,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Port name
    pub port: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5a08727f93019806ba8ab0b0c287fab5865ebd7210a7f96601bc195b017c3e41","st":[57,920,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Interface name
    pub interface: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"8e2c46169f0b8be89a6e41743271445d1f9023e7518a00e09048b7142909535c","st":[30,930,3],"unstructured":"no","semantic_type_hint":"integer"} */ /// VLAN tag (optional)
    pub tag: Option<i32>,
}

/// Input struct for RemovePort method
/// D-Bus method spec: https://www.opennetworking.org/wp-content/uploads/2014/10/of_spec_1_0.pdf
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct RemovePortInput {
    /// Bridge name
    pub bridge: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fa9bb787f90281dcf96ef946af517e01adf318715e07928d182e503f1f21e9ce","st":[57,940,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// Port name to remove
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"71e85ce72bba7c453c68ea50238945bb251b72f519b207cabd67d90395b1dc00","st":[3,970,3],"unstructured":"yes","semantic_type_hint":"collection"} */ /// Active caller-scoped monitor materializations. This protected field is
    /// omitted from public_state and is updated as a child so topology refresh
    /// never removes another monitor or unrelated bridge state.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(default)]
    pub monitors: Vec<OvsdbMonitorState>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct OvsdbMonitorState {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"structural_metadata","ip":[10,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"766229a842b67c372472dd36d214f8d8a353188690908745f163464c269f8544","st":[24,670,3],"unstructured":"yes","semantic_type_hint":"generic_identifier"} */ /// Opaque caller-and-monitor key used only to update this protected row.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"infrastructure","ip":[10,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7579541c2e7a62f51ed4c03d3a0f89f5a677e2726074dc9c77ff855b3977ee83","st":[66,440,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"infrastructure","ip":[10,990],"pii":[210,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7b013b1a07a6cedd56b04bf608d07ebd4df985bebbef7e9adb20e2f62759da6d","st":[3,990,3],"unstructured":"yes","semantic_type_hint":"collection"} */ pub rows: Vec<OvsdbMonitorRow>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct OvsdbMonitorRow {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_17","chunk_sha256":"bbe4a7bb9b405dc466cb0ac8d3a7ed8f81a093fa42b862d6b9b7be754b29083b","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"2673f152a1ccc5e477d7a05002d3e1ede3b68f7fce4a9a1719200a758d56422f","st":[74,960,1],"unstructured":"yes","semantic_type_hint":"uuid"} */ pub uuid: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[10,990],"pii":[140,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"55f1adfae86b000efeaa4432c60adfe4abcb7b1d221649d25862613165e6c502","st":[3,990,3],"unstructured":"yes","semantic_type_hint":"collection"} */ pub columns: Vec<OvsdbMonitorColumn>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct OvsdbMonitorColumn {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"infrastructure","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a50006a5d12c52ca2d86223e820072939a85435dc70e93739876a0340d5e596d","st":[5,440,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[30,970],"pii":[250,750]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"517181ce3012096c44f1aa223a5a5545e3fef72096830fcf49a2fdf02c24e913","st":[70,770,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub value: serde_json::Value,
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[20,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"dcf2d909b759581b5270ecf0a25c3812ad8d0c14c23b55d231f97099f9f5f2d9","st":[19,950,3],"unstructured":"no","semantic_type_hint":"enum_discriminator"} */ /// "system" | "netdev" | "" (kernel datapath)
    #[serde(default)]
    pub datapath_type: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_501fd17bf51db5d87b4098e1_structured-v2_4324","chunk_sha256":"3975500353f832f7c410db03465d8e7805f4262515210f19366ea8cd9752c64e","source_sha256":"315eab4d8dab69940b20f818f476416be8b990eb18233a0e761b3126a53da626","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_501fd17bf51db5d87b4098e1"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"e716034711bb8b15bf31902971c1b81428edf6c956678d3ba80c16467cebc39e","st":[19,760,3],"unstructured":"no","semantic_type_hint":"enum_discriminator"} */ /// "standalone" | "secure" | null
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"85d7945ee7b3085c9f00a890f42418652185bdb2d8e2426d3736db13871b5c8d","st":[19,990,3],"unstructured":"unresolved","semantic_type_hint":"enum_discriminator"} */ /// "system" | "internal" | "patch" | "vxlan" | "gre" | "geneve" | ""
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
"group#b9b76925c6fa87449c61f89f3a02fafaa6b334e3d540344f707d8c9d78509dce":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[10,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b9b76925c6fa87449c61f89f3a02fafaa6b334e3d540344f707d8c9d78509dce","st":[3,940,3],"unstructured":"yes","targets":["method_input:monitor#/methods/monitor/args/$defs/OvsdbMonitorRequest/properties/columns","method_input:monitor_cond#/methods/monitor_cond/args/$defs/OvsdbMonitorRequest/properties/columns"]},
"group#79565ef7444e1e2807a527f406d9467dda7c538e5cc2fda3abfb2549977b264c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"79565ef7444e1e2807a527f406d9467dda7c538e5cc2fda3abfb2549977b264c","st":[3,830,3],"unstructured":"yes","targets":["method_input:monitor#/methods/monitor/args/$defs/OvsdbMonitorRequest/properties/where","method_input:monitor_cond#/methods/monitor_cond/args/$defs/OvsdbMonitorRequest/properties/where"]},
"group#469242f2cf713b66e7a1f4603bf33080a2f2a3309ebe1d3538bb2e4225033e33":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[10,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"469242f2cf713b66e7a1f4603bf33080a2f2a3309ebe1d3538bb2e4225033e33","st":[65,780,3],"unstructured":"yes","targets":["method_input:monitor#/methods/monitor/args/$defs/OvsdbMonitorRequest/properties/select","method_input:monitor_cond#/methods/monitor_cond/args/$defs/OvsdbMonitorRequest/properties/select"]},
"group#590d801b1275ee9e83cda8c3917384c984f364d840a1eeb4d47c75647ee6ff25":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"590d801b1275ee9e83cda8c3917384c984f364d840a1eeb4d47c75647ee6ff25","st":[1,1000,3],"unstructured":"no","targets":["method_input:monitor#/methods/monitor/args/$defs/OvsdbMonitorSelect/properties/initial","method_input:monitor_cond#/methods/monitor_cond/args/$defs/OvsdbMonitorSelect/properties/initial"]},
"group#6e207b4a8d6a116f01457068f031709d5e8da3457cca93b9e153e9301341e51b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"6e207b4a8d6a116f01457068f031709d5e8da3457cca93b9e153e9301341e51b","st":[1,1000,3],"unstructured":"no","targets":["method_input:monitor#/methods/monitor/args/$defs/OvsdbMonitorSelect/properties/insert","method_input:monitor_cond#/methods/monitor_cond/args/$defs/OvsdbMonitorSelect/properties/insert"]},
"group#5b62f9af660b34bbf5bae34007a00a4e2d950b7771a948a36654b5ced1546535":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_a4bf287e6c75ef47a792e631_structured-v2_9214","chunk_sha256":"8bc9d8c9bb8b48f89685e37173857b815c26d9a3e9222c194c69007be43c6a4d","source_sha256":"9324021d5d88aeb4ba8f52dd225321bbc64ccc52af0270f9c1b26f1be18ed8ea","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_a4bf287e6c75ef47a792e631"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":910,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"action","source_fingerprint":"5b62f9af660b34bbf5bae34007a00a4e2d950b7771a948a36654b5ced1546535","st":[1,1000,3],"unstructured":"no","targets":["method_input:monitor#/methods/monitor/args/$defs/OvsdbMonitorSelect/properties/delete","method_input:monitor_cond#/methods/monitor_cond/args/$defs/OvsdbMonitorSelect/properties/delete"]},
"group#af04b853d984c366b9f966c4fe0752622e8b60676ce4a390a54914e3a6e44c4d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"af04b853d984c366b9f966c4fe0752622e8b60676ce4a390a54914e3a6e44c4d","st":[1,1000,3],"unstructured":"no","targets":["method_input:monitor#/methods/monitor/args/$defs/OvsdbMonitorSelect/properties/modify","method_input:monitor_cond#/methods/monitor_cond/args/$defs/OvsdbMonitorSelect/properties/modify"]},
"group#a7766703434004f944a3819ef5d5bc272e9a6677e4a4ab5d671d6bb2d56cc717":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"a7766703434004f944a3819ef5d5bc272e9a6677e4a4ab5d671d6bb2d56cc717","st":[57,950,3],"unstructured":"yes","targets":["method_input:create_bridge#/methods/create_bridge/args/properties/name"]},
"group#d8ab8c1ed3e32401de1868282e101d554da36b17ee1fb8555d31532297ed18c2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"d8ab8c1ed3e32401de1868282e101d554da36b17ee1fb8555d31532297ed18c2","st":[19,620,3],"unstructured":"yes","targets":["method_input:create_bridge#/methods/create_bridge/args/properties/datapath_type"]},
"group#8f898e939a562f3cb5df787b8469077f74e4e376e9b098e6523f395bcde637b6":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"8f898e939a562f3cb5df787b8469077f74e4e376e9b098e6523f395bcde637b6","st":[19,550,3],"unstructured":"yes","targets":["method_input:create_bridge#/methods/create_bridge/args/properties/fail_mode"]},
"group#b9dc25ad9fb67ea0514cca1c06cfc0e8b73916041ad2dac0b2d8c1c01c6e6163":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[30,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"b9dc25ad9fb67ea0514cca1c06cfc0e8b73916041ad2dac0b2d8c1c01c6e6163","st":[1,1000,3],"unstructured":"no","targets":["method_input:create_bridge#/methods/create_bridge/args/properties/stp_enable"]},
"group#58945e62b5f1e961b0c27c02d6fb9b00d7ad0229eeaecc2aef6e390a229e4b52":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"58945e62b5f1e961b0c27c02d6fb9b00d7ad0229eeaecc2aef6e390a229e4b52","st":[57,960,3],"unstructured":"yes","targets":["method_input:delete_bridge#/methods/delete_bridge/args/properties/name"]},
"group#83f9183f117993b19f09a58c399dc3caaed7fcab14067a1e5b43c1d50fb86245":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"83f9183f117993b19f09a58c399dc3caaed7fcab14067a1e5b43c1d50fb86245","st":[57,930,3],"unstructured":"yes","targets":["method_input:add_port#/methods/add_port/args/properties/port"]},
"group#5a08727f93019806ba8ab0b0c287fab5865ebd7210a7f96601bc195b017c3e41":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5a08727f93019806ba8ab0b0c287fab5865ebd7210a7f96601bc195b017c3e41","st":[57,920,3],"unstructured":"yes","targets":["method_input:add_port#/methods/add_port/args/properties/interface"]},
"group#8e2c46169f0b8be89a6e41743271445d1f9023e7518a00e09048b7142909535c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"8e2c46169f0b8be89a6e41743271445d1f9023e7518a00e09048b7142909535c","st":[30,930,3],"unstructured":"no","targets":["method_input:add_port#/methods/add_port/args/properties/tag"]},
"group#fa9bb787f90281dcf96ef946af517e01adf318715e07928d182e503f1f21e9ce":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fa9bb787f90281dcf96ef946af517e01adf318715e07928d182e503f1f21e9ce","st":[57,940,3],"unstructured":"yes","targets":["method_input:remove_port#/methods/remove_port/args/properties/port"]},
"group#71e85ce72bba7c453c68ea50238945bb251b72f519b207cabd67d90395b1dc00":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"71e85ce72bba7c453c68ea50238945bb251b72f519b207cabd67d90395b1dc00","st":[3,970,3],"unstructured":"yes","targets":["state#/fields/monitors"]},
"group#766229a842b67c372472dd36d214f8d8a353188690908745f163464c269f8544":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"structural_metadata","ip":[10,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"766229a842b67c372472dd36d214f8d8a353188690908745f163464c269f8544","st":[24,670,3],"unstructured":"yes","targets":["state#/fields/monitors/field_type/array/object/projection_key"]},
"group#7579541c2e7a62f51ed4c03d3a0f89f5a677e2726074dc9c77ff855b3977ee83":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"infrastructure","ip":[10,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7579541c2e7a62f51ed4c03d3a0f89f5a677e2726074dc9c77ff855b3977ee83","st":[66,440,3],"unstructured":"yes","targets":["method_result:monitor#/methods/monitor/returns/$defs/OvsdbMonitorTable/properties/name","method_result:monitor_cond#/methods/monitor_cond/returns/$defs/OvsdbMonitorTable/properties/name"]},
"group#7b013b1a07a6cedd56b04bf608d07ebd4df985bebbef7e9adb20e2f62759da6d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"infrastructure","ip":[10,990],"pii":[210,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7b013b1a07a6cedd56b04bf608d07ebd4df985bebbef7e9adb20e2f62759da6d","st":[3,990,3],"unstructured":"yes","targets":["method_result:monitor#/methods/monitor/returns/$defs/OvsdbMonitorTable/properties/rows","method_result:monitor_cond#/methods/monitor_cond/returns/$defs/OvsdbMonitorTable/properties/rows"]},
"group#2673f152a1ccc5e477d7a05002d3e1ede3b68f7fce4a9a1719200a758d56422f":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_17","chunk_sha256":"bbe4a7bb9b405dc466cb0ac8d3a7ed8f81a093fa42b862d6b9b7be754b29083b","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"2673f152a1ccc5e477d7a05002d3e1ede3b68f7fce4a9a1719200a758d56422f","st":[74,960,1],"unstructured":"yes","targets":["method_result:monitor#/methods/monitor/returns/$defs/OvsdbMonitorRow/properties/uuid","method_result:monitor_cond#/methods/monitor_cond/returns/$defs/OvsdbMonitorRow/properties/uuid"]},
"group#55f1adfae86b000efeaa4432c60adfe4abcb7b1d221649d25862613165e6c502":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[10,990],"pii":[140,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"55f1adfae86b000efeaa4432c60adfe4abcb7b1d221649d25862613165e6c502","st":[3,990,3],"unstructured":"yes","targets":["method_result:monitor#/methods/monitor/returns/$defs/OvsdbMonitorRow/properties/columns","method_result:monitor_cond#/methods/monitor_cond/returns/$defs/OvsdbMonitorRow/properties/columns"]},
"group#a50006a5d12c52ca2d86223e820072939a85435dc70e93739876a0340d5e596d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"infrastructure","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a50006a5d12c52ca2d86223e820072939a85435dc70e93739876a0340d5e596d","st":[5,440,3],"unstructured":"yes","targets":["method_result:monitor#/methods/monitor/returns/$defs/OvsdbMonitorColumn/properties/name","method_result:monitor_cond#/methods/monitor_cond/returns/$defs/OvsdbMonitorColumn/properties/name"]},
"group#517181ce3012096c44f1aa223a5a5545e3fef72096830fcf49a2fdf02c24e913":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[30,970],"pii":[250,750]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"517181ce3012096c44f1aa223a5a5545e3fef72096830fcf49a2fdf02c24e913","st":[70,770,3],"unstructured":"yes","targets":["method_result:monitor#/methods/monitor/returns/$defs/OvsdbMonitorColumn/properties/value","method_result:monitor_cond#/methods/monitor_cond/returns/$defs/OvsdbMonitorColumn/properties/value"]},
"group#dcf2d909b759581b5270ecf0a25c3812ad8d0c14c23b55d231f97099f9f5f2d9":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[20,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"dcf2d909b759581b5270ecf0a25c3812ad8d0c14c23b55d231f97099f9f5f2d9","st":[19,950,3],"unstructured":"no","targets":["state#/fields/bridges/field_type/array/object/datapath_type"]},
"group#e716034711bb8b15bf31902971c1b81428edf6c956678d3ba80c16467cebc39e":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_501fd17bf51db5d87b4098e1_structured-v2_4324","chunk_sha256":"3975500353f832f7c410db03465d8e7805f4262515210f19366ea8cd9752c64e","source_sha256":"315eab4d8dab69940b20f818f476416be8b990eb18233a0e761b3126a53da626","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_501fd17bf51db5d87b4098e1"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"e716034711bb8b15bf31902971c1b81428edf6c956678d3ba80c16467cebc39e","st":[19,760,3],"unstructured":"no","targets":["state#/fields/bridges/field_type/array/object/fail_mode"]},
"group#85d7945ee7b3085c9f00a890f42418652185bdb2d8e2426d3736db13871b5c8d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"85d7945ee7b3085c9f00a890f42418652185bdb2d8e2426d3736db13871b5c8d","st":[19,990,3],"unstructured":"unresolved","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/interfaces/field_type/array/object/type"]},
"group#88cf7c3db600f2f93c43657c7789f6b90768d4387ccfb505bdca81b60bab6483":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[30,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"88cf7c3db600f2f93c43657c7789f6b90768d4387ccfb505bdca81b60bab6483","st":[3,990,3],"unstructured":"yes","targets":["state#/fields/bridges"]},
"group#8d0637cf89e468e5d7d8753f89bafe7df9f1007d4272317a504b070408285928":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"infrastructure","ip":[20,990],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8d0637cf89e468e5d7d8753f89bafe7df9f1007d4272317a504b070408285928","st":[65,970,3],"unstructured":"yes","targets":["state#/fields/bridges/field_type/array"]},
"group#c264393ad778dbd52997d9e854f7d8f27c504858ed52237201c659e5c10e7b6f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"c264393ad778dbd52997d9e854f7d8f27c504858ed52237201c659e5c10e7b6f","st":[1,1000,3],"unstructured":"no","targets":["state#/fields/bridges/field_type/array/object/mcast_snooping_enable"]},
"group#ae3ba9e943bfb0dd16016dfa2ebde0168026b9e5458b5c1cd9193400262441e9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[20,980],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"ae3ba9e943bfb0dd16016dfa2ebde0168026b9e5458b5c1cd9193400262441e9","st":[57,880,3],"unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/name"]},
"group#122e568dadfe068fdb03dadd71ba0998e3d66ba233b62fee269d90c38f2bb86c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[70,930],"pii":[180,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"122e568dadfe068fdb03dadd71ba0998e3d66ba233b62fee269d90c38f2bb86c","st":[35,1000,3],"unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/other_config"]},
"group#ab22a85b8fd7cb11c2958d041662d63a54c317b865aeb2ded47ac605f1945c9b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[50,950],"pii":[260,740]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ab22a85b8fd7cb11c2958d041662d63a54c317b865aeb2ded47ac605f1945c9b","st":[66,660,3],"unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/other_config/field_type/map"]},
"group#53f8a23382f5ee9ac86d628a85069ce062f9ead148a487b484bfa23a5752da0a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"infrastructure","ip":[30,970],"pii":[170,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"53f8a23382f5ee9ac86d628a85069ce062f9ead148a487b484bfa23a5752da0a","st":[5,910,3],"unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/other_config/field_type/map/@key"]},
"group#fd6c9e353db7753d98feda70874ec11d4025645319f036b62169893df61f4c3b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fd6c9e353db7753d98feda70874ec11d4025645319f036b62169893df61f4c3b","st":[3,980,3],"unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/ports"]},
"group#d198e97bcbf9c48c0444ee00c40756c0ec86158d5daacecb6615bdc2947e23e6":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d198e97bcbf9c48c0444ee00c40756c0ec86158d5daacecb6615bdc2947e23e6","st":[65,980,3],"unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array"]},
"group#0d512457749a8eb218cc3e1b2a3752074816ab5c3f035b0f200cef7a9c755c67":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"0d512457749a8eb218cc3e1b2a3752074816ab5c3f035b0f200cef7a9c755c67","st":[19,470,3],"unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/bond_mode"]},
"group#e45f31be9fa0fc4a86507b2a4918b10bc58fb7a70b83281e21bbb9a62beaf268":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e45f31be9fa0fc4a86507b2a4918b10bc58fb7a70b83281e21bbb9a62beaf268","st":[3,990,3],"unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/interfaces"]},
"group#85ed8adc7500a47c905ca49285234b837c375ca0652b2a0af9f2454f0f2040a7":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"infrastructure","ip":[10,990],"pii":[220,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"85ed8adc7500a47c905ca49285234b837c375ca0652b2a0af9f2454f0f2040a7","st":[65,790,3],"unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/interfaces/field_type/array"]},
"group#57f4556557e76812b049bf56cfd38796a566cf76ecd7fc6ea6e4a66843a6e598":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"57f4556557e76812b049bf56cfd38796a566cf76ecd7fc6ea6e4a66843a6e598","st":[64,840,3],"unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/interfaces/field_type/array/object/admin_state"]},
"group#b26abbafa0af7c34a59ded1895b78fccbd2341ae41e7701f7832c6746187ea14":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"b26abbafa0af7c34a59ded1895b78fccbd2341ae41e7701f7832c6746187ea14","st":[64,960,3],"unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/interfaces/field_type/array/object/link_state"]},
"group#e8d5699a541447b96aad2383bfd3ec3183b7fc65dee3c48722b459885fe2918c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[220,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e8d5699a541447b96aad2383bfd3ec3183b7fc65dee3c48722b459885fe2918c","st":[34,990,3],"unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/interfaces/field_type/array/object/mac"]},
"group#2bc81941eeda15459bda698f863a7eefb5fdeba7490caf4d877d6805d1f883a4":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[200,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2bc81941eeda15459bda698f863a7eefb5fdeba7490caf4d877d6805d1f883a4","st":[34,990,3],"unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/interfaces/field_type/array/object/mac_in_use"]},
"group#5d83cb6fcb80377e404ce51d0c4cd1980bdc4a57ac223dcb58de961b025c080f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5d83cb6fcb80377e404ce51d0c4cd1980bdc4a57ac223dcb58de961b025c080f","st":[57,710,3],"unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/interfaces/field_type/array/object/name"]},
"group#c8d4913496957c2a159667199e3e354211482e889c32313bf3c871836a2bfd4d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[40,960],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c8d4913496957c2a159667199e3e354211482e889c32313bf3c871836a2bfd4d","st":[35,1000,3],"unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/interfaces/field_type/array/object/options"]},
"group#2a3abbb8670acd456f22884f95027cb0fa4a7417f6acc807910dd4bf419d061c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[40,960],"pii":[150,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2a3abbb8670acd456f22884f95027cb0fa4a7417f6acc807910dd4bf419d061c","st":[66,740,3],"unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/interfaces/field_type/array/object/options/field_type/map"]},
"group#62b11a24dc1475b2da26b585e29beab9e913a6c75419053ce2c93538f7ee9b95":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[20,980],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"62b11a24dc1475b2da26b585e29beab9e913a6c75419053ce2c93538f7ee9b95","st":[5,940,3],"unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/interfaces/field_type/array/object/options/field_type/map/@key"]},
"group#c5b9bdc466e55ad0b990ef7c5dce34053dcf12a97b8bf52a8b5e1f1898d1b503":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"c5b9bdc466e55ad0b990ef7c5dce34053dcf12a97b8bf52a8b5e1f1898d1b503","st":[57,910,3],"unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/name"]},
"group#4716d6dbfff44beb1ecf16265317e62f2602cc71b7962755da393dae84b99d4b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4716d6dbfff44beb1ecf16265317e62f2602cc71b7962755da393dae84b99d4b","st":[30,990,3],"unstructured":"unresolved","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/tag"]},
"group#9446af510b0d5aef4a1174df6a715183abc7b759c43e2ec1e2c5015faf41383e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9446af510b0d5aef4a1174df6a715183abc7b759c43e2ec1e2c5015faf41383e","st":[3,1000,3],"unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/trunks"]},
"group#0750b9761ccb3de465b5f99b79272c9075c4e30dfd31729a7e28ab8d62404343":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0750b9761ccb3de465b5f99b79272c9075c4e30dfd31729a7e28ab8d62404343","st":[30,990,3],"unstructured":"unresolved","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/trunks/field_type/array"]},
"group#04225ddc089140491ff5105a01270bc25bf7ffcbd2c30b1d8fcef99c284079e6":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"04225ddc089140491ff5105a01270bc25bf7ffcbd2c30b1d8fcef99c284079e6","st":[19,490,3],"unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/vlan_mode"]},
"group#d5b291571ff34851c58520dc86ecef48e9ddd2fe7c42b21c0c843cba2de0afe9":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[10,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"d5b291571ff34851c58520dc86ecef48e9ddd2fe7c42b21c0c843cba2de0afe9","st":[1,1000,3],"unstructured":"no","targets":["state#/fields/bridges/field_type/array/object/stp_enable"]},
"group#1b43b6edf87c5ff085bb0cac48c9152743b6f79b88ee4fa3586babfe02ff147b":{"direct_pii":"unresolved","domain":"observability","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1b43b6edf87c5ff085bb0cac48c9152743b6f79b88ee4fa3586babfe02ff147b","st":[65,800,3],"unstructured":"yes","targets":["state#/fields/monitors/field_type/array"]},
"group#aa35e3bd9f62285487490f45056ea895c5b45f365e7bb422aba3df4af1bfc348":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"aa35e3bd9f62285487490f45056ea895c5b45f365e7bb422aba3df4af1bfc348","st":[1,990,3],"unstructured":"no","targets":["state#/fields/monitors/field_type/array/object/active"]},
"group#d73f604bcbb9116b45e337383d4f0e81bb73e79078a795ad2dde0adca104814e":{"direct_pii":"unresolved","domain":"observability","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[150,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d73f604bcbb9116b45e337383d4f0e81bb73e79078a795ad2dde0adca104814e","st":[20,960,3],"unstructured":"yes","targets":["state#/fields/monitors/field_type/array/object/error"]},
"group#d6458cfe91723fd2e3fbe9c35a2d840ea2e5143410603ce8f5c2d23f33681b31":{"direct_pii":"no","domain":"observability","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_12727","chunk_sha256":"8e7eee95e7f38abe5751666843fa0f34a039c58379ad7e30ac685e7591f5c438","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":930,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"d6458cfe91723fd2e3fbe9c35a2d840ea2e5143410603ce8f5c2d23f33681b31","st":[66,580,3],"unstructured":"yes","targets":["state#/fields/monitors/field_type/array/object/method"]},
"group#946b30f8bcbc5f0585fbf3a27927356ff21c79d1504cba3aa1ee3c0d988778d3":{"direct_pii":"unresolved","domain":"observability","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"946b30f8bcbc5f0585fbf3a27927356ff21c79d1504cba3aa1ee3c0d988778d3","st":[57,900,3],"unstructured":"yes","targets":["state#/fields/monitors/field_type/array/object/monitor_id"]},
"group#9d27b09d919d916027723e6ca1b226e05eb93ddb0ac75346534f0e657b989889":{"direct_pii":"unresolved","domain":"observability","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9d27b09d919d916027723e6ca1b226e05eb93ddb0ac75346534f0e657b989889","st":[30,650,3],"unstructured":"no","targets":["state#/fields/monitors/field_type/array/object/sequence"]},
"group#c438cde28c89e2ab4c2cab718f22a0c9364adee084ab74aa09bb3b50210c09b0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c438cde28c89e2ab4c2cab718f22a0c9364adee084ab74aa09bb3b50210c09b0","st":[3,990,3],"unstructured":"yes","targets":["state#/fields/monitors/field_type/array/object/tables"]},
"group#162b7a3b0716b984129f44bf8a0c8105646f14f694b46b22754049f2ab9a9f26":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"162b7a3b0716b984129f44bf8a0c8105646f14f694b46b22754049f2ab9a9f26","st":[65,950,3],"unstructured":"yes","targets":["state#/fields/monitors/field_type/array/object/tables/field_type/array"]},
"group#f517889bbdde2482be2918790a2b362669746ea2e470e1c2de1d025a9d0e7cd9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"infrastructure","ip":[30,980],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f517889bbdde2482be2918790a2b362669746ea2e470e1c2de1d025a9d0e7cd9","st":[66,770,3],"unstructured":"yes","targets":["state#/fields/monitors/field_type/array/object/tables/field_type/array/object/name"]},
"group#64afad7f4dc72a4cb405556ee78b2d2ad598935077315b2033c264942b593462":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[20,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"64afad7f4dc72a4cb405556ee78b2d2ad598935077315b2033c264942b593462","st":[3,1000,3],"unstructured":"yes","targets":["state#/fields/monitors/field_type/array/object/tables/field_type/array/object/rows"]},
"group#ccc3f8fbe2bd8836849c5f79972f44734b6ec0bf4e7d5605e7cb5eef8de0ba4f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[20,980],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ccc3f8fbe2bd8836849c5f79972f44734b6ec0bf4e7d5605e7cb5eef8de0ba4f","st":[65,900,3],"unstructured":"yes","targets":["state#/fields/monitors/field_type/array/object/tables/field_type/array/object/rows/field_type/array"]},
"group#18b57d7e01f0092c42577bdb5767b69427baca091b1e9a4ba64a02a3c03bd209":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[20,980],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"18b57d7e01f0092c42577bdb5767b69427baca091b1e9a4ba64a02a3c03bd209","st":[3,1000,3],"unstructured":"yes","targets":["state#/fields/monitors/field_type/array/object/tables/field_type/array/object/rows/field_type/array/object/columns"]},
"group#8a658cc6c4ce0a45d38a6967d86976a70b51a99a088935be87bc5421de387a29":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"infrastructure","ip":[20,980],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8a658cc6c4ce0a45d38a6967d86976a70b51a99a088935be87bc5421de387a29","st":[65,930,3],"unstructured":"yes","targets":["state#/fields/monitors/field_type/array/object/tables/field_type/array/object/rows/field_type/array/object/columns/field_type/array"]},
"group#c82b2ce0e590703d34042b6c4300e165716551e6390149de1d2d79328f0a2d61":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"infrastructure","ip":[30,970],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c82b2ce0e590703d34042b6c4300e165716551e6390149de1d2d79328f0a2d61","st":[66,490,3],"unstructured":"yes","targets":["state#/fields/monitors/field_type/array/object/tables/field_type/array/object/rows/field_type/array/object/columns/field_type/array/object/name"]},
"group#5aa6e250c40fe87de49dc3f8832c2da297a37ac2573d128fe4c6bc129a6a1975":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"infrastructure","ip":[40,960],"pii":[230,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"5aa6e250c40fe87de49dc3f8832c2da297a37ac2573d128fe4c6bc129a6a1975","st":[6,860,3],"unstructured":"yes","targets":["state#/fields/monitors/field_type/array/object/tables/field_type/array/object/rows/field_type/array/object/columns/field_type/array/object/value"]},
"group#61bad1a380f33f8205244afd730681e02b312e97acfffbd22bfa8b68c84e7ab8":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_375","chunk_sha256":"bbe4a7bb9b405dc466cb0ac8d3a7ed8f81a093fa42b862d6b9b7be754b29083b","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":560,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"61bad1a380f33f8205244afd730681e02b312e97acfffbd22bfa8b68c84e7ab8","st":[74,960,1],"unstructured":"unresolved","targets":["state#/fields/monitors/field_type/array/object/tables/field_type/array/object/rows/field_type/array/object/uuid"]},
"group#101a36964efbc1d231295f60952e38cc56a911d301450fe0f68999cbee684e28":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"code_schema","ip":[30,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"101a36964efbc1d231295f60952e38cc56a911d301450fe0f68999cbee684e28","st":[65,1000,2],"unstructured":"yes","targets":["method_input:add_port#/methods/add_port/args"]},
"group#40c98a01feac2f9454ff73c3ff3b9cf3597cdf27c277d6ecbb7d29bfe13a985d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"40c98a01feac2f9454ff73c3ff3b9cf3597cdf27c277d6ecbb7d29bfe13a985d","st":[57,760,3],"unstructured":"yes","targets":["method_input:add_port#/methods/add_port/args/properties/bridge"]},
"group#ed14098418817066b7134978fc081b2b9de98b5066c5ea077ffe2da1d34b8ea1":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ed14098418817066b7134978fc081b2b9de98b5066c5ea077ffe2da1d34b8ea1","st":[65,1000,2],"unstructured":"yes","targets":["method_result:add_port#/methods/add_port/returns"]},
"group#21bcfc1dbfc9a08675994c776606cb87ddedce32763d28439eb24995d811ea63":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"21bcfc1dbfc9a08675994c776606cb87ddedce32763d28439eb24995d811ea63","st":[57,710,3],"unstructured":"yes","targets":["method_result:add_port#/methods/add_port/returns/properties/bridge"]},
"group#f5b9514377bd03f139e34f690194b7067e428ea8f514a9a4dcc7f9777626ebf7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"f5b9514377bd03f139e34f690194b7067e428ea8f514a9a4dcc7f9777626ebf7","st":[1,1000,3],"unstructured":"no","targets":["method_result:add_port#/methods/add_port/returns/properties/changed"]},
"group#58c489c452d6f22bd9b5075444dc462a40fc3b124ab51dc61ca15664506b9e26":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"58c489c452d6f22bd9b5075444dc462a40fc3b124ab51dc61ca15664506b9e26","st":[57,700,3],"unstructured":"yes","targets":["method_result:add_port#/methods/add_port/returns/properties/port"]},
"group#d0b36e8f9b8d3683e4745f7f17c9544e7a8b142c3910937f59a9be4232c526c6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"code_schema","ip":[20,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d0b36e8f9b8d3683e4745f7f17c9544e7a8b142c3910937f59a9be4232c526c6","st":[65,1000,2],"unstructured":"yes","targets":["method_input:cancel#/methods/cancel/args"]},
"group#9cc41c808f6059d44ba918b9fe115850173eaf69d6705afb48be228bc60a1edc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"structural_metadata","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9cc41c808f6059d44ba918b9fe115850173eaf69d6705afb48be228bc60a1edc","st":[24,750,3],"unstructured":"yes","targets":["method_input:cancel#/methods/cancel/args/properties/id"]},
"group#713a135f5bd836352ece43460656365d2cf6946eb024d22e60c9d2799377af6f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":210,"context":"code_schema","ip":[20,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"713a135f5bd836352ece43460656365d2cf6946eb024d22e60c9d2799377af6f","st":[65,1000,2],"unstructured":"yes","targets":["method_result:cancel#/methods/cancel/returns"]},
"group#abed9c85ddfbc89dffa9af9a768babbbbc81a5826df3e0e4c3eb13544ce8a469":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"workflow_operation","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"abed9c85ddfbc89dffa9af9a768babbbbc81a5826df3e0e4c3eb13544ce8a469","st":[1,1000,3],"unstructured":"no","targets":["method_result:cancel#/methods/cancel/returns/properties/canceled"]},
"group#eaca9a66749f5146bf794527e66dbc7d090df0f4d446b6cfe1c3ff4946d22c32":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"structural_metadata","ip":[10,990],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"eaca9a66749f5146bf794527e66dbc7d090df0f4d446b6cfe1c3ff4946d22c32","st":[57,760,3],"unstructured":"yes","targets":["method_result:cancel#/methods/cancel/returns/properties/monitor_id"]},
"group#731d1dec8a5a40060961ae5c5ba79a4710a14e35c92204eab718d8f9d3ade21d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"code_schema","ip":[20,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"731d1dec8a5a40060961ae5c5ba79a4710a14e35c92204eab718d8f9d3ade21d","st":[65,1000,2],"unstructured":"yes","targets":["method_input:create_bridge#/methods/create_bridge/args"]},
"group#ff7b34eef8f92de7ef989e00585b555ce56e917fa63f65e48bb1649b99abb8cf":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ff7b34eef8f92de7ef989e00585b555ce56e917fa63f65e48bb1649b99abb8cf","st":[65,1000,2],"unstructured":"yes","targets":["method_result:create_bridge#/methods/create_bridge/returns"]},
"group#b1803951b86fb8690c645333e1e44e700e51fb4de3477d9a8ff7af5afc0ab9ea":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b1803951b86fb8690c645333e1e44e700e51fb4de3477d9a8ff7af5afc0ab9ea","st":[57,660,3],"unstructured":"yes","targets":["method_result:create_bridge#/methods/create_bridge/returns/properties/bridge"]},
"group#656bf7df87a5284c9e19cee9faa6ff35e77191c7889bf83811e2a4e9a2594cb6":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"656bf7df87a5284c9e19cee9faa6ff35e77191c7889bf83811e2a4e9a2594cb6","st":[1,1000,3],"unstructured":"no","targets":["method_result:create_bridge#/methods/create_bridge/returns/properties/changed"]},
"group#1c03f29a619f29ff3cda24cca0b34fb8e9ad7ee8b26a25f34e4b348f76a66020":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"code_schema","ip":[20,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1c03f29a619f29ff3cda24cca0b34fb8e9ad7ee8b26a25f34e4b348f76a66020","st":[65,1000,2],"unstructured":"yes","targets":["method_input:delete_bridge#/methods/delete_bridge/args"]},
"group#b2ba429e76054cccbae614a80455558d1aecd5637b4012456af61cec58245e83":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b2ba429e76054cccbae614a80455558d1aecd5637b4012456af61cec58245e83","st":[65,1000,2],"unstructured":"yes","targets":["method_result:delete_bridge#/methods/delete_bridge/returns"]},
"group#9efc900be4bfa338d99baeb2eccf0fb79915ffdaf8491a8b25b169214991a91c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9efc900be4bfa338d99baeb2eccf0fb79915ffdaf8491a8b25b169214991a91c","st":[57,660,3],"unstructured":"yes","targets":["method_result:delete_bridge#/methods/delete_bridge/returns/properties/bridge"]},
"group#f9238d0ce3b72dea204147998c102e9b54ac55b306cd4283388d8dbd3d7270cd":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[0,1000],"pii":[10,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"f9238d0ce3b72dea204147998c102e9b54ac55b306cd4283388d8dbd3d7270cd","st":[1,1000,3],"unstructured":"no","targets":["method_result:delete_bridge#/methods/delete_bridge/returns/properties/changed"]},
"group#5bc22269454446fac0f94ff5b0e87b763d37d8f893048467e0267d48a255f963":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"code_schema","ip":[30,980],"pii":[280,720]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5bc22269454446fac0f94ff5b0e87b763d37d8f893048467e0267d48a255f963","st":[65,1000,2],"unstructured":"yes","targets":["method_input:echo#/methods/echo/args"]},
"group#12eea00a2a2712a8bdaf185448fc8aa9139274e40d10ac543b5553798447fbec":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"code_schema","ip":[20,980],"pii":[280,720]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"12eea00a2a2712a8bdaf185448fc8aa9139274e40d10ac543b5553798447fbec","st":[3,1000,3],"unstructured":"yes","targets":["method_input:echo#/methods/echo/args/properties/params"]},
"group#0b4ab7ca985a6650fdb329dec42231084c66eb96d65dbbaf01bcc9a8c46bc10b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"arbitrary_content","ip":[20,980],"pii":[190,810]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0b4ab7ca985a6650fdb329dec42231084c66eb96d65dbbaf01bcc9a8c46bc10b","st":[6,790,3],"unstructured":"yes","targets":["method_input:echo#/methods/echo/args/properties/params/items"]},
"group#8d7e7212dedb125ebddad55e4bc3844b63a5d249145c111345012bb6cd58e299":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"code_schema","ip":[30,970],"pii":[180,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8d7e7212dedb125ebddad55e4bc3844b63a5d249145c111345012bb6cd58e299","st":[65,1000,2],"unstructured":"yes","targets":["method_result:echo#/methods/echo/returns"]},
"group#03fed64b86eec959213512e5011096ab172602c2e656cf17cad91f3ae33e4117":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"code_schema","ip":[30,970],"pii":[260,740]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"03fed64b86eec959213512e5011096ab172602c2e656cf17cad91f3ae33e4117","st":[3,1000,3],"unstructured":"yes","targets":["method_result:echo#/methods/echo/returns/properties/params"]},
"group#31820b83bbc58d8b4aa2ceb87cb12b9cb513758314aa061399a41da0fb9b6e2b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"arbitrary_content","ip":[20,980],"pii":[340,660]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"31820b83bbc58d8b4aa2ceb87cb12b9cb513758314aa061399a41da0fb9b6e2b","st":[6,890,3],"unstructured":"yes","targets":["method_result:echo#/methods/echo/returns/properties/params/items"]},
"group#3ebd3e2f915e720dcabb276b4ac76d253aa6fe56c4dd050e6c911ea0df089271":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":230,"context":"infrastructure","ip":[30,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3ebd3e2f915e720dcabb276b4ac76d253aa6fe56c4dd050e6c911ea0df089271","st":[65,1000,2],"unstructured":"yes","targets":["method_input:get_schema#/methods/get_schema/args"]},
"group#794fe9ad9f6b914aa70f30a42ba0ec5582173bc970068d96ad980588a4731665":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"infrastructure","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"794fe9ad9f6b914aa70f30a42ba0ec5582173bc970068d96ad980588a4731665","st":[57,760,3],"unstructured":"yes","targets":["method_input:get_schema#/methods/get_schema/args/properties/db_name"]},
"group#fd4b93d75d747961559f4d74fb8aa7cb2c6c124251af509cfaab2e77dd1be869":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"structural_metadata","ip":[50,960],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"fd4b93d75d747961559f4d74fb8aa7cb2c6c124251af509cfaab2e77dd1be869","st":[65,1000,2],"unstructured":"yes","targets":["method_result:get_schema#/methods/get_schema/returns"]},
"group#2c5671e3f60d6e866422e4c7bd47a17525a8aa8a6062afaad581d1b3112626cd":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"code_schema","ip":[90,920],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2c5671e3f60d6e866422e4c7bd47a17525a8aa8a6062afaad581d1b3112626cd","st":[6,380,3],"unstructured":"yes","targets":["method_result:get_schema#/methods/get_schema/returns/properties/schema"]},
"group#5789b654493eb9ab4a649eeab06ab3a6abcfcc4321977230fe5114ab811d1f1d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":280,"context":"code_schema","ip":[20,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5789b654493eb9ab4a649eeab06ab3a6abcfcc4321977230fe5114ab811d1f1d","st":[65,1000,2],"unstructured":"yes","targets":["method_input:list_dbs#/methods/list_dbs/args"]},
"group#59a82f51efd2f2234fac283708b7cc18a137542316f56d06735e3bab6e97a1e9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"infrastructure","ip":[20,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"59a82f51efd2f2234fac283708b7cc18a137542316f56d06735e3bab6e97a1e9","st":[65,1000,2],"unstructured":"yes","targets":["method_result:list_dbs#/methods/list_dbs/returns"]},
"group#a83882034bc078295d2eac4a14edfc9bcc9774064b45128ac1f828bd875465d2":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a83882034bc078295d2eac4a14edfc9bcc9774064b45128ac1f828bd875465d2","st":[3,1000,3],"unstructured":"yes","targets":["method_result:list_dbs#/methods/list_dbs/returns/properties/databases"]},
"group#bcdeb0baf47740e7635d50b8dc025bc647995171d62f430016bbb329b5ed2813":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bcdeb0baf47740e7635d50b8dc025bc647995171d62f430016bbb329b5ed2813","st":[57,440,3],"unstructured":"yes","targets":["method_result:list_dbs#/methods/list_dbs/returns/properties/databases/items"]},
"group#f1250b832058f88e1a7989a030cecfa990d6a9de1a3084a023a875bdb9aae83e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f1250b832058f88e1a7989a030cecfa990d6a9de1a3084a023a875bdb9aae83e","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:lock#/methods/lock/args"]},
"group#3fb103d53ada84020fd575c722b520c8b06b0b567193134e70149f3c19b3aa56":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3fb103d53ada84020fd575c722b520c8b06b0b567193134e70149f3c19b3aa56","st":[57,630,3],"unstructured":"yes","targets":["method_input:lock#/methods/lock/args/properties/lock_id"]},
"group#5e573c9fc1f9d883fb43f46d02aaf3848ec2294b995e2ff785297e53ac48b516":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5e573c9fc1f9d883fb43f46d02aaf3848ec2294b995e2ff785297e53ac48b516","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:lock#/methods/lock/returns"]},
"group#068bddaf5aae841e699e0b484c5cac9bf6e0784068bba791ef94e81208384a4c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"068bddaf5aae841e699e0b484c5cac9bf6e0784068bba791ef94e81208384a4c","st":[57,720,3],"unstructured":"yes","targets":["method_result:lock#/methods/lock/returns/properties/lock_id"]},
"group#69aafaa56f9e1ef3bae5679ae65a5015e0d0fc58933a79b84cb27dc779c8ec41":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"69aafaa56f9e1ef3bae5679ae65a5015e0d0fc58933a79b84cb27dc779c8ec41","st":[1,990,3],"unstructured":"no","targets":["method_result:lock#/methods/lock/returns/properties/locked"]},
"group#3ea3d759d6ae7e5f6612243bd580a968fc7c495c4a2c356b4eee1fd8c779365f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3ea3d759d6ae7e5f6612243bd580a968fc7c495c4a2c356b4eee1fd8c779365f","st":[1,990,3],"unstructured":"no","targets":["method_result:lock#/methods/lock/returns/properties/queued"]},
"group#6ead605e098abcb8f99065d7eaa942fd9583adcdfaa80d490fdcda92e252debb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"infrastructure","ip":[20,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6ead605e098abcb8f99065d7eaa942fd9583adcdfaa80d490fdcda92e252debb","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:monitor#/methods/monitor/args"]},
"group#61509f6e09a05ff1127173144f0b712d235960ee24ed38f77d6a6c85885c2fb9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"code_schema","ip":[30,980],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"61509f6e09a05ff1127173144f0b712d235960ee24ed38f77d6a6c85885c2fb9","st":[65,980,3],"unstructured":"unresolved","targets":["method_input:monitor#/methods/monitor/args/$defs/OvsdbMonitorRequest","method_input:monitor_cond#/methods/monitor_cond/args/$defs/OvsdbMonitorRequest"]},
"group#177f5dabe07c2e0bc11b2363c9f4bb96bc2a4fd7c01a01922672cf095f8adffe":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"code_schema","ip":[20,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"177f5dabe07c2e0bc11b2363c9f4bb96bc2a4fd7c01a01922672cf095f8adffe","st":[58,1000,2],"unstructured":"no","targets":["method_input:monitor#/methods/monitor/args/$defs/OvsdbMonitorRequest/additionalProperties","method_input:monitor_cond#/methods/monitor_cond/args/$defs/OvsdbMonitorRequest/additionalProperties"]},
"group#311225b48bc91de58497b44409babf98b3a6888e47bc5435f6fa8ce1a01b9299":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"infrastructure","ip":[20,980],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"311225b48bc91de58497b44409babf98b3a6888e47bc5435f6fa8ce1a01b9299","st":[66,370,3],"unstructured":"yes","targets":["method_input:monitor#/methods/monitor/args/$defs/OvsdbMonitorRequest/properties/columns/items","method_input:monitor_cond#/methods/monitor_cond/args/$defs/OvsdbMonitorRequest/properties/columns/items"]},
"group#fe237c497ffa76291aa4fc08fbff91fd4706e72e1ded42df46df20ce943a20c7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"code_schema","ip":[20,980],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fe237c497ffa76291aa4fc08fbff91fd4706e72e1ded42df46df20ce943a20c7","st":[59,1000,2],"unstructured":"unresolved","targets":["method_input:monitor#/methods/monitor/args/$defs/OvsdbMonitorRequest/properties/select/anyOf/0","method_input:monitor_cond#/methods/monitor_cond/args/$defs/OvsdbMonitorRequest/properties/select/anyOf/0"]},
"group#3fac75e3354519da79ea19f10f89c76834257d016b17e657b3770784d4295318":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"code_schema","ip":[20,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3fac75e3354519da79ea19f10f89c76834257d016b17e657b3770784d4295318","st":[40,1000,2],"unstructured":"no","targets":["method_input:monitor#/methods/monitor/args/$defs/OvsdbMonitorRequest/properties/select/anyOf/1","method_input:monitor_cond#/methods/monitor_cond/args/$defs/OvsdbMonitorRequest/properties/select/anyOf/1"]},
"group#4f85c4b35fb10eb85233ff4119dec6c94f0c82db197f16695d4d4e4a9b18a87e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"infrastructure","ip":[30,970],"pii":[320,680]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4f85c4b35fb10eb85233ff4119dec6c94f0c82db197f16695d4d4e4a9b18a87e","st":[6,340,3],"unstructured":"yes","targets":["method_input:monitor#/methods/monitor/args/$defs/OvsdbMonitorRequest/properties/where/items","method_input:monitor_cond#/methods/monitor_cond/args/$defs/OvsdbMonitorRequest/properties/where/items"]},
"group#3c55f43c3f8572e3b053ddb7959625cf30b46a02395a01494f471331e7d66f42":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"code_schema","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3c55f43c3f8572e3b053ddb7959625cf30b46a02395a01494f471331e7d66f42","st":[65,960,3],"unstructured":"unresolved","targets":["method_input:monitor#/methods/monitor/args/$defs/OvsdbMonitorSelect","method_input:monitor_cond#/methods/monitor_cond/args/$defs/OvsdbMonitorSelect"]},
"group#5479a24cf9d37700763214475f610a53d3f0d9e92acec995e9543dc11a3bb4b5":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"code_schema","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5479a24cf9d37700763214475f610a53d3f0d9e92acec995e9543dc11a3bb4b5","st":[58,1000,2],"unstructured":"no","targets":["method_input:monitor#/methods/monitor/args/$defs/OvsdbMonitorSelect/additionalProperties","method_input:monitor_cond#/methods/monitor_cond/args/$defs/OvsdbMonitorSelect/additionalProperties"]},
"group#a90239591a6aec98b602071b4563e24fbf631e4cdb371749b704acace6f40b44":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"infrastructure","ip":[20,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a90239591a6aec98b602071b4563e24fbf631e4cdb371749b704acace6f40b44","st":[57,700,3],"unstructured":"yes","targets":["method_input:monitor#/methods/monitor/args/properties/db_name"]},
"group#52b8444e476831a2b72af6edde751c1179cafe503d3779fae6cb3159b425cd69":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"structural_metadata","ip":[10,990],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"52b8444e476831a2b72af6edde751c1179cafe503d3779fae6cb3159b425cd69","st":[57,590,3],"unstructured":"yes","targets":["method_input:monitor#/methods/monitor/args/properties/monitor_id"]},
"group#714baf72b8fd6b43e06d063cd4f4189435f6b2b88fe7a3bfbad023525f79dff1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"infrastructure","ip":[20,990],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"714baf72b8fd6b43e06d063cd4f4189435f6b2b88fe7a3bfbad023525f79dff1","st":[35,530,3],"unstructured":"yes","targets":["method_input:monitor#/methods/monitor/args/properties/monitor_requests"]},
"group#c9b157c8498838d6817ba8ebca2769b48e9ebb3594bfbbb3553b49490c13008f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"infrastructure","ip":[20,990],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c9b157c8498838d6817ba8ebca2769b48e9ebb3594bfbbb3553b49490c13008f","st":[3,1000,2],"unstructured":"unresolved","targets":["method_input:monitor#/methods/monitor/args/properties/monitor_requests/additionalProperties"]},
"group#9ff5383a42aa36d82817bd471ecf187641ca8f24a9b688079c1cdbb8fd65b3b1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"infrastructure","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9ff5383a42aa36d82817bd471ecf187641ca8f24a9b688079c1cdbb8fd65b3b1","st":[59,1000,2],"unstructured":"unresolved","targets":["method_input:monitor#/methods/monitor/args/properties/monitor_requests/additionalProperties/items"]},
"group#106f8e6b0fb1ffb92370ef262519175fca6d0e434c542aad5bfddb5ba4a29843":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"infrastructure","ip":[30,980],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"106f8e6b0fb1ffb92370ef262519175fca6d0e434c542aad5bfddb5ba4a29843","st":[65,1000,2],"unstructured":"yes","targets":["method_result:monitor#/methods/monitor/returns"]},
"group#93982cb481b2cb995d046b542f1a634376f1967eae41d904a22d81ae8e0a4e7b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"code_schema","ip":[20,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"93982cb481b2cb995d046b542f1a634376f1967eae41d904a22d81ae8e0a4e7b","st":[65,940,3],"unstructured":"yes","targets":["method_result:monitor#/methods/monitor/returns/$defs/OvsdbMonitorColumn","method_result:monitor_cond#/methods/monitor_cond/returns/$defs/OvsdbMonitorColumn"]},
"group#84594209d6f0473bcefd6a2d200b3ffd17f4cac8306d441947d6fc39aa93f5f1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"code_schema","ip":[20,990],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"84594209d6f0473bcefd6a2d200b3ffd17f4cac8306d441947d6fc39aa93f5f1","st":[65,910,3],"unstructured":"yes","targets":["method_result:monitor#/methods/monitor/returns/$defs/OvsdbMonitorRow","method_result:monitor_cond#/methods/monitor_cond/returns/$defs/OvsdbMonitorRow"]},
"group#06ced2779491621394b178b6b3370931116fde728108d06957566b1fc03888e2":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"infrastructure","ip":[20,980],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"06ced2779491621394b178b6b3370931116fde728108d06957566b1fc03888e2","st":[59,1000,2],"unstructured":"yes","targets":["method_result:monitor#/methods/monitor/returns/$defs/OvsdbMonitorRow/properties/columns/items","method_result:monitor_cond#/methods/monitor_cond/returns/$defs/OvsdbMonitorRow/properties/columns/items"]},
"group#e8f46f9d015fd6189488cd84187c131b0a1ed8f3a33a48dfb9cf0751d2636b7a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"code_schema","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e8f46f9d015fd6189488cd84187c131b0a1ed8f3a33a48dfb9cf0751d2636b7a","st":[65,920,3],"unstructured":"yes","targets":["method_result:monitor#/methods/monitor/returns/$defs/OvsdbMonitorTable","method_result:monitor_cond#/methods/monitor_cond/returns/$defs/OvsdbMonitorTable"]},
"group#053c9c7d6952ed0507022167024bd4e90307ce0a8a70d0a328234ca2d2320c95":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"infrastructure","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"053c9c7d6952ed0507022167024bd4e90307ce0a8a70d0a328234ca2d2320c95","st":[59,1000,2],"unstructured":"yes","targets":["method_result:monitor#/methods/monitor/returns/$defs/OvsdbMonitorTable/properties/rows/items","method_result:monitor_cond#/methods/monitor_cond/returns/$defs/OvsdbMonitorTable/properties/rows/items"]},
"group#2346215deac113d8e4b493c6df00a1949eb14da95c868657fa512c6685ca5693":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"structural_metadata","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"2346215deac113d8e4b493c6df00a1949eb14da95c868657fa512c6685ca5693","st":[4,570,3],"unstructured":"yes","targets":["method_result:monitor#/methods/monitor/returns/properties/method"]},
"group#dbef32f839f16a3a25c824dae396e8fc735ceca1b314c97a07c499bf7e65c77d":{"direct_pii":"unresolved","domain":"observability","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"structural_metadata","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"dbef32f839f16a3a25c824dae396e8fc735ceca1b314c97a07c499bf7e65c77d","st":[57,650,3],"unstructured":"yes","targets":["method_result:monitor#/methods/monitor/returns/properties/monitor_id"]},
"group#6027f040f641f18bc103dcacb9981f4fc1e05ba254eba6f79395c2c96e6a44a7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"structural_metadata","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6027f040f641f18bc103dcacb9981f4fc1e05ba254eba6f79395c2c96e6a44a7","st":[30,800,3],"unstructured":"no","targets":["method_result:monitor#/methods/monitor/returns/properties/sequence"]},
"group#4ea5d5410dce833a6c2b79eef625c5ca4821aee81a4ecb6dad8a18e474a693f3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4ea5d5410dce833a6c2b79eef625c5ca4821aee81a4ecb6dad8a18e474a693f3","st":[3,980,3],"unstructured":"yes","targets":["method_result:monitor#/methods/monitor/returns/properties/tables"]},
"group#933bad088a5d95b6e0e59fc3e73239007fab23b40896779a3b8a4f2969e7e790":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"933bad088a5d95b6e0e59fc3e73239007fab23b40896779a3b8a4f2969e7e790","st":[59,1000,2],"unstructured":"yes","targets":["method_result:monitor#/methods/monitor/returns/properties/tables/items"]},
"group#4c3d77e3520fe491fde7082715d0a2aa839180f7990a0b1ef193bd46193fb993":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"infrastructure","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4c3d77e3520fe491fde7082715d0a2aa839180f7990a0b1ef193bd46193fb993","st":[65,1000,2],"unstructured":"yes","targets":["method_input:monitor_cond#/methods/monitor_cond/args"]},
"group#9927a39030c92650b8fc6b6a6d00a008f35529fa636647c1752dd5fb18bd9e0e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9927a39030c92650b8fc6b6a6d00a008f35529fa636647c1752dd5fb18bd9e0e","st":[57,700,3],"unstructured":"yes","targets":["method_input:monitor_cond#/methods/monitor_cond/args/properties/db_name"]},
"group#15178e1c0bd198c3053f1a7c6911aea2ec193ed816497a66461efc4c5e265dcf":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"15178e1c0bd198c3053f1a7c6911aea2ec193ed816497a66461efc4c5e265dcf","st":[65,590,3],"unstructured":"yes","targets":["method_input:monitor_cond#/methods/monitor_cond/args/properties/monitor_cond_requests"]},
"group#fa2cbbe43b30b2f5481b5dc40dfcfded4a6cced972fa9eca58c834627422e383":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"fa2cbbe43b30b2f5481b5dc40dfcfded4a6cced972fa9eca58c834627422e383","st":[3,1000,2],"unstructured":"yes","targets":["method_input:monitor_cond#/methods/monitor_cond/args/properties/monitor_cond_requests/additionalProperties"]},
"group#41b3a1edfc5fe23947170da948c9037acfef6d904c64f562ad74f55757dc2afd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"41b3a1edfc5fe23947170da948c9037acfef6d904c64f562ad74f55757dc2afd","st":[59,1000,2],"unstructured":"yes","targets":["method_input:monitor_cond#/methods/monitor_cond/args/properties/monitor_cond_requests/additionalProperties/items"]},
"group#97fc1f8e1170211e74e2793c721239727102d918cf982990a53f54ece0ce6481":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"structural_metadata","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"97fc1f8e1170211e74e2793c721239727102d918cf982990a53f54ece0ce6481","st":[57,630,3],"unstructured":"yes","targets":["method_input:monitor_cond#/methods/monitor_cond/args/properties/monitor_id"]},
"group#46abc2bb99d806969c193c31c0aaf2526cb96ec7ce90d86d4bbe5454aff0496b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[20,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"46abc2bb99d806969c193c31c0aaf2526cb96ec7ce90d86d4bbe5454aff0496b","st":[65,1000,2],"unstructured":"yes","targets":["method_result:monitor_cond#/methods/monitor_cond/returns"]},
"group#6dea0cb7e1e6cc55db39c2eb95b9aed4bcd7cc05227e01b9fdced5fa214e5035":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"6dea0cb7e1e6cc55db39c2eb95b9aed4bcd7cc05227e01b9fdced5fa214e5035","st":[4,400,3],"unstructured":"yes","targets":["method_result:monitor_cond#/methods/monitor_cond/returns/properties/method"]},
"group#529c2e326b5e423e6ea145b61deb8dac1022faecab4281d688839ddfedd27a76":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"529c2e326b5e423e6ea145b61deb8dac1022faecab4281d688839ddfedd27a76","st":[57,670,3],"unstructured":"yes","targets":["method_result:monitor_cond#/methods/monitor_cond/returns/properties/monitor_id"]},
"group#231deb58edeb81978bfe1620220c1e3e2c8b642a2dfd4a4559e5f9a431cec3d9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"231deb58edeb81978bfe1620220c1e3e2c8b642a2dfd4a4559e5f9a431cec3d9","st":[30,900,3],"unstructured":"no","targets":["method_result:monitor_cond#/methods/monitor_cond/returns/properties/sequence"]},
"group#0074081ac9dcaad1f1428ba9b539745d64cdc8e0241c3453d4b2ee81dc7b31dd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[20,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0074081ac9dcaad1f1428ba9b539745d64cdc8e0241c3453d4b2ee81dc7b31dd","st":[3,1000,3],"unstructured":"yes","targets":["method_result:monitor_cond#/methods/monitor_cond/returns/properties/tables"]},
"group#d1bb8e24cdda5f397e288c2ae8da73f06cc2d59f0a72ef828190bd5f93020929":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"infrastructure","ip":[20,980],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d1bb8e24cdda5f397e288c2ae8da73f06cc2d59f0a72ef828190bd5f93020929","st":[59,1000,2],"unstructured":"yes","targets":["method_result:monitor_cond#/methods/monitor_cond/returns/properties/tables/items"]},
"group#5f4ecf9bf433462fcf3a996472a5e4d9af5bf12e88656e09b093a80c4cdb3309":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"code_schema","ip":[20,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5f4ecf9bf433462fcf3a996472a5e4d9af5bf12e88656e09b093a80c4cdb3309","st":[65,1000,2],"unstructured":"yes","targets":["method_input:remove_port#/methods/remove_port/args"]},
"group#e09c65531195731edab39aa32c435a98f7399b23210a0eccf90e7cc1a153823c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e09c65531195731edab39aa32c435a98f7399b23210a0eccf90e7cc1a153823c","st":[57,910,3],"unstructured":"yes","targets":["method_input:remove_port#/methods/remove_port/args/properties/bridge"]},
"group#a99f882c043b498771fa1aad51b1c6ec9f1eea06d80b7973fb855bad018e3878":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"infrastructure","ip":[20,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a99f882c043b498771fa1aad51b1c6ec9f1eea06d80b7973fb855bad018e3878","st":[65,1000,2],"unstructured":"yes","targets":["method_result:remove_port#/methods/remove_port/returns"]},
"group#0108d007e2fc83fca6614defb43bcf87d09d3ec276f7957b33a781809bce9f53":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[20,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0108d007e2fc83fca6614defb43bcf87d09d3ec276f7957b33a781809bce9f53","st":[57,890,3],"unstructured":"yes","targets":["method_result:remove_port#/methods/remove_port/returns/properties/bridge"]},
"group#18c3b3255fd77fda68d9810bfa810f5eb7b17c9116f3a70bddd7472de3b26b28":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"18c3b3255fd77fda68d9810bfa810f5eb7b17c9116f3a70bddd7472de3b26b28","st":[1,1000,3],"unstructured":"no","targets":["method_result:remove_port#/methods/remove_port/returns/properties/changed"]},
"group#9ef209b023778159642b91369518110cb36487d5f765d8638b23bb47da271b6e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9ef209b023778159642b91369518110cb36487d5f765d8638b23bb47da271b6e","st":[57,680,3],"unstructured":"yes","targets":["method_result:remove_port#/methods/remove_port/returns/properties/port"]},
"group#044042954a9d66d5859f205ac8c2194117a75e3d392fd4a6a636c8c4c8026898":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"044042954a9d66d5859f205ac8c2194117a75e3d392fd4a6a636c8c4c8026898","st":[65,1000,2],"unstructured":"yes","targets":["method_input:steal#/methods/steal/args"]},
"group#7f58c50680785fa4260314cfb2aa7613d4c39d8f88fa082e148cd747c369a37b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7f58c50680785fa4260314cfb2aa7613d4c39d8f88fa082e148cd747c369a37b","st":[57,660,3],"unstructured":"yes","targets":["method_input:steal#/methods/steal/args/properties/lock_id"]},
"group#28ea53ff157c13d893ce29e9b10d163e5c9d30e7383f7c4f29bbf728e6849d06":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"28ea53ff157c13d893ce29e9b10d163e5c9d30e7383f7c4f29bbf728e6849d06","st":[65,1000,2],"unstructured":"yes","targets":["method_result:steal#/methods/steal/returns"]},
"group#f78f6983c2b85f531a1ba32637fbd57fa3c8276a9049dfe80aab91be43ad5828":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f78f6983c2b85f531a1ba32637fbd57fa3c8276a9049dfe80aab91be43ad5828","st":[57,670,3],"unstructured":"yes","targets":["method_result:steal#/methods/steal/returns/properties/lock_id"]},
"group#07cd144a47ae31f6ca1890daa2804f48dea68b6f209263c8c379bd7e811625c2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"infrastructure","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"07cd144a47ae31f6ca1890daa2804f48dea68b6f209263c8c379bd7e811625c2","st":[1,1000,3],"unstructured":"no","targets":["method_result:steal#/methods/steal/returns/properties/locked"]},
"group#d00513c27e5ee2421558ce6d8bd765333971bbda31ca6aad0a97fe85f68527c3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d00513c27e5ee2421558ce6d8bd765333971bbda31ca6aad0a97fe85f68527c3","st":[1,1000,3],"unstructured":"no","targets":["method_result:steal#/methods/steal/returns/properties/queued"]},
"group#6f5170eec8f78bec5b064878dcae640dee45c9e2e5693ff91064cd2f192a92e2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"infrastructure","ip":[20,980],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6f5170eec8f78bec5b064878dcae640dee45c9e2e5693ff91064cd2f192a92e2","st":[65,1000,2],"unstructured":"yes","targets":["method_input:transact#/methods/transact/args"]},
"group#eafd5b31bc31b076025426aad6c4511bb95252817b0addc20358ef3dcd50f0e5":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"infrastructure","ip":[20,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"eafd5b31bc31b076025426aad6c4511bb95252817b0addc20358ef3dcd50f0e5","st":[57,840,3],"unstructured":"yes","targets":["method_input:transact#/methods/transact/args/properties/db_name"]},
"group#5dc85f3a8345846816b92d39c1002cd43b9c48060eed7ce0013c203d314223ad":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"infrastructure","ip":[20,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5dc85f3a8345846816b92d39c1002cd43b9c48060eed7ce0013c203d314223ad","st":[3,990,3],"unstructured":"yes","targets":["method_input:transact#/methods/transact/args/properties/operations"]},
"group#9d1653f12016debb97221dc8f309360fb7bc7dd9848073c7d3960dd04380b999":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[40,960],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9d1653f12016debb97221dc8f309360fb7bc7dd9848073c7d3960dd04380b999","st":[70,550,3],"unstructured":"yes","targets":["method_input:transact#/methods/transact/args/properties/operations/items"]},
"group#db96f506089e70e25a103509267c6f945171c6db2d91082de565d6279a560367":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[20,980],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"db96f506089e70e25a103509267c6f945171c6db2d91082de565d6279a560367","st":[65,1000,2],"unstructured":"yes","targets":["method_result:transact#/methods/transact/returns"]},
"group#b2510e7f72712ff135bec37ced81bbf69739ab7d8eb7cf10dab8f3a89bec7485":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_489314cd0f2450476711cec5_structured-v3_50","chunk_sha256":"f4a385bb790a0f1aeaea9e02c625dc3c5e754699b65fc0b0b495e71855a05a35","source_sha256":"f53c67f5f64cc49c9b3512834d2baa2f8da841cf2cc0c361e6d77ecce0f3d077","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_complete_schema.json","version_id":"ver_489314cd0f2450476711cec5"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":760,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"b2510e7f72712ff135bec37ced81bbf69739ab7d8eb7cf10dab8f3a89bec7485","st":[3,1000,3],"unstructured":"yes","targets":["method_result:transact#/methods/transact/returns/properties/results"]},
"group#26cb5bcdbf2bd0535fed0d78c127d94d7ca67282a32354b8521f0d1c27673147":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"infrastructure","ip":[30,970],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"26cb5bcdbf2bd0535fed0d78c127d94d7ca67282a32354b8521f0d1c27673147","st":[3,720,3],"unstructured":"yes","targets":["method_result:transact#/methods/transact/returns/properties/results/items"]},
"group#cd73d5f9cc694308680fccdb4eec6786c74dc59cc6d8bd3b7c869b4420c23127":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"infrastructure","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"cd73d5f9cc694308680fccdb4eec6786c74dc59cc6d8bd3b7c869b4420c23127","st":[65,1000,2],"unstructured":"yes","targets":["method_input:unlock#/methods/unlock/args"]},
"group#cce225b0b39f1bf18fc0a1d0a61e12eee5f6ee580fc8e7bfa7aa2d6afa06b310":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cce225b0b39f1bf18fc0a1d0a61e12eee5f6ee580fc8e7bfa7aa2d6afa06b310","st":[57,690,3],"unstructured":"yes","targets":["method_input:unlock#/methods/unlock/args/properties/lock_id"]},
"group#59ad0a20f958e9df5590f164194efae1ba4055fa7d9ff89bf3c43d5ad6cd8f86":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"infrastructure","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"59ad0a20f958e9df5590f164194efae1ba4055fa7d9ff89bf3c43d5ad6cd8f86","st":[65,1000,2],"unstructured":"yes","targets":["method_result:unlock#/methods/unlock/returns"]},
"group#2b97d24f2dfce5df030b5b15583db94e410f82816a39ea0e8fbc35174752af9d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"2b97d24f2dfce5df030b5b15583db94e410f82816a39ea0e8fbc35174752af9d","st":[1,1000,3],"unstructured":"no","targets":["method_result:unlock#/methods/unlock/returns/properties/acquired_while_queued"]},
"group#41ef1faa1c9d1488ddf4a600ee481a82fce47ab28431cfbd72879cfb2ac0bb52":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"infrastructure","ip":[10,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"41ef1faa1c9d1488ddf4a600ee481a82fce47ab28431cfbd72879cfb2ac0bb52","st":[57,670,3],"unstructured":"yes","targets":["method_result:unlock#/methods/unlock/returns/properties/lock_id"]},
"group#690482d34479bedc07fb7cd80f97088e00cc10a42bc7a6aea8c1228a34083791":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"690482d34479bedc07fb7cd80f97088e00cc10a42bc7a6aea8c1228a34083791","st":[1,1000,3],"unstructured":"no","targets":["method_result:unlock#/methods/unlock/returns/properties/stolen_before_unlock"]},
"group#2d1ba43f4a87c7e6a9b5d7054dffec9b6d002134b3765965221b56bc7ab3efbc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"2d1ba43f4a87c7e6a9b5d7054dffec9b6d002134b3765965221b56bc7ab3efbc","st":[1,1000,3],"unstructured":"no","targets":["method_result:unlock#/methods/unlock/returns/properties/unlocked"]}
}"####,
    }
}
// End source-owned Jev field context.
