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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[10,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1ca2caac583d484b8c542c274955fb93505eaf09e94ee28a9f476aad23a8b977","unstructured":"yes"} */ pub columns: Vec<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"57f23bc764ec5a143358838480a388b3a628668eab38027e378e88de317f289b","unstructured":"yes"} */ #[serde(default, rename = "where", skip_serializing_if = "Option::is_none")]
    pub where_: Option<Vec<serde_json::Value>>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[10,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"104eb29ad3c120b9a446ffbdb8e8dda7e1e7c45491f064ac4cbb783a72448356","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub select: Option<OvsdbMonitorSelect>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OvsdbMonitorSelect {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"034df87e15041e399b53d1d25532dc656cda82c4168b433463c537f73f28973e","unstructured":"no"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initial: Option<bool>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"1f55cd966031b05b0e6e1f091a1a4c3cf0e860875c9b28a25217f379d9103fbf","unstructured":"no"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub insert: Option<bool>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_a4bf287e6c75ef47a792e631_structured-v2_9214","chunk_sha256":"8bc9d8c9bb8b48f89685e37173857b815c26d9a3e9222c194c69007be43c6a4d","source_sha256":"9324021d5d88aeb4ba8f52dd225321bbc64ccc52af0270f9c1b26f1be18ed8ea","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_a4bf287e6c75ef47a792e631"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":910,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"action","source_fingerprint":"adc87dce69568286f1d3d0d3393ecda135dcd50584fd5dc85d23aa6b8a37f52c","unstructured":"no"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delete: Option<bool>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"256f563f8c47c1bd88a09ddb1afbb137c40f8673d5c041ba1508778397d0c89c","unstructured":"no"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"89549cb926a64c0b23f39602cfb1cbbcd4926be06a4ce7d31e417c2804773037","unstructured":"yes"} */ /// Bridge name
    pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"7039f41f0c62bd39118dfe1200b35c6e2a39f745f18359e4935afc44319d2526","unstructured":"yes"} */ /// Datapath type (e.g., "system", "internal")
    pub datapath_type: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"39732dedb112b530c6ea279b97ebd4ac299967832695470667c256f597730bf0","unstructured":"yes"} */ /// Fail mode (secure or standalone)
    pub fail_mode: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[30,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"be1f13f5c4ae51cc34684931fe7191925e1323238798949ccf947536f514320f","unstructured":"no"} */ /// Enable STP
    pub stp_enable: Option<bool>,
}

/// Input struct for DeleteBridge method
/// D-Bus method spec: https://www.opennetworking.org/wp-content/uploads/2014/10/of_spec_1_0.pdf
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DeleteBridgeInput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4339769462ae4140697805c6a05d3c0d2fc5dc95118ea359e43888cdf5dfd769","unstructured":"yes"} */ /// Bridge name to delete
    pub name: String,
}

/// Input struct for AddPort method
/// D-Bus method spec: https://www.opennetworking.org/wp-content/uploads/2014/10/of_spec_1_0.pdf
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct AddPortInput {
    /// Bridge name
    pub bridge: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0a34b7596cbc9fdc6c846ebf4297a562c7e46e2f76ade5c284cab1c1a1282cc5","unstructured":"yes"} */ /// Port name
    pub port: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fefd7884c402ada329a3a3b37434722ef195ca9299f71857dc3c49243652b7fa","unstructured":"yes"} */ /// Interface name
    pub interface: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"ec262bc9c4194e2b59d9c3ee35b1010dfb031eb3800847d7f0a12208518c08e8","unstructured":"no"} */ /// VLAN tag (optional)
    pub tag: Option<i32>,
}

/// Input struct for RemovePort method
/// D-Bus method spec: https://www.opennetworking.org/wp-content/uploads/2014/10/of_spec_1_0.pdf
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct RemovePortInput {
    /// Bridge name
    pub bridge: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ff8a59c05f02f42db5c27e0664b90b1ad70bb5b34ec5b5c4438f6441128c93d4","unstructured":"yes"} */ /// Port name to remove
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8e89afacc54897dbfd1bd7ea3a0f30c2c5e59fa6c36aa8b9e468f01913ea6a54","unstructured":"yes"} */ /// Active caller-scoped monitor materializations. This protected field is
    /// omitted from public_state and is updated as a child so topology refresh
    /// never removes another monitor or unrelated bridge state.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(default)]
    pub monitors: Vec<OvsdbMonitorState>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct OvsdbMonitorState {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"structural_metadata","ip":[10,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"6bee47b82420aea75cfbc9185c301f242300adc720ca718171ad6b7013548293","unstructured":"yes"} */ /// Opaque caller-and-monitor key used only to update this protected row.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"infrastructure","ip":[10,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0a145897a18bc26e609231f9d85e890ab4323dbc14c6418dcb6ec5929af3f4ba","unstructured":"yes"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"infrastructure","ip":[10,990],"pii":[210,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e7ec194caeb62ac6e174046c31e3da4619c3421d74d84785e0a27a440bb2e3f0","unstructured":"yes"} */ pub rows: Vec<OvsdbMonitorRow>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct OvsdbMonitorRow {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_17","chunk_sha256":"bbe4a7bb9b405dc466cb0ac8d3a7ed8f81a093fa42b862d6b9b7be754b29083b","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"b92ea0902017c873c65419ad8ac9f66767a6e7f3ee656df02a8dfbcf1277d94f","unstructured":"yes"} */ pub uuid: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[10,990],"pii":[140,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"17ed49458e2350bf78a35c1c4f1ac0cf5533ad95111851c5a91f25008ccde740","unstructured":"yes"} */ pub columns: Vec<OvsdbMonitorColumn>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct OvsdbMonitorColumn {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"infrastructure","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"97a2c1a4e182baaf1003a044e5c3b71ba3bef153e4c355831b0594bd7b409f63","unstructured":"yes"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[30,970],"pii":[250,750]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"710dbd8347eba2df74472224f3c24209725afe7c3e9d24534368af23c28febac","unstructured":"yes"} */ pub value: serde_json::Value,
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[20,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"c811f017e3b2417ec163e3247bb0959377e767efc9cafa611df881cea1532415","unstructured":"no"} */ /// "system" | "netdev" | "" (kernel datapath)
    #[serde(default)]
    pub datapath_type: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_501fd17bf51db5d87b4098e1_structured-v2_4324","chunk_sha256":"3975500353f832f7c410db03465d8e7805f4262515210f19366ea8cd9752c64e","source_sha256":"315eab4d8dab69940b20f818f476416be8b990eb18233a0e761b3126a53da626","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_501fd17bf51db5d87b4098e1"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"e1ef7ecfe0a4f0d970e989633af3dbc8e82edd3b5f85078a15c5fe350ad0e2f5","unstructured":"no"} */ /// "standalone" | "secure" | null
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"aac02ae10b122b57c272a15368b096298b1fbea671dddc009f659f2bd0844550","unstructured":"unresolved"} */ /// "system" | "internal" | "patch" | "vxlan" | "gre" | "geneve" | ""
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
"group#1ca2caac583d484b8c542c274955fb93505eaf09e94ee28a9f476aad23a8b977":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[10,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1ca2caac583d484b8c542c274955fb93505eaf09e94ee28a9f476aad23a8b977","unstructured":"yes","targets":["method_input:monitor#/methods/monitor/args/$defs/OvsdbMonitorRequest/properties/columns","method_input:monitor_cond#/methods/monitor_cond/args/$defs/OvsdbMonitorRequest/properties/columns"]},
"group#57f23bc764ec5a143358838480a388b3a628668eab38027e378e88de317f289b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"57f23bc764ec5a143358838480a388b3a628668eab38027e378e88de317f289b","unstructured":"yes","targets":["method_input:monitor#/methods/monitor/args/$defs/OvsdbMonitorRequest/properties/where","method_input:monitor_cond#/methods/monitor_cond/args/$defs/OvsdbMonitorRequest/properties/where"]},
"group#104eb29ad3c120b9a446ffbdb8e8dda7e1e7c45491f064ac4cbb783a72448356":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[10,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"104eb29ad3c120b9a446ffbdb8e8dda7e1e7c45491f064ac4cbb783a72448356","unstructured":"yes","targets":["method_input:monitor#/methods/monitor/args/$defs/OvsdbMonitorRequest/properties/select","method_input:monitor_cond#/methods/monitor_cond/args/$defs/OvsdbMonitorRequest/properties/select"]},
"group#034df87e15041e399b53d1d25532dc656cda82c4168b433463c537f73f28973e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"034df87e15041e399b53d1d25532dc656cda82c4168b433463c537f73f28973e","unstructured":"no","targets":["method_input:monitor#/methods/monitor/args/$defs/OvsdbMonitorSelect/properties/initial","method_input:monitor_cond#/methods/monitor_cond/args/$defs/OvsdbMonitorSelect/properties/initial"]},
"group#1f55cd966031b05b0e6e1f091a1a4c3cf0e860875c9b28a25217f379d9103fbf":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"1f55cd966031b05b0e6e1f091a1a4c3cf0e860875c9b28a25217f379d9103fbf","unstructured":"no","targets":["method_input:monitor#/methods/monitor/args/$defs/OvsdbMonitorSelect/properties/insert","method_input:monitor_cond#/methods/monitor_cond/args/$defs/OvsdbMonitorSelect/properties/insert"]},
"group#adc87dce69568286f1d3d0d3393ecda135dcd50584fd5dc85d23aa6b8a37f52c":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_a4bf287e6c75ef47a792e631_structured-v2_9214","chunk_sha256":"8bc9d8c9bb8b48f89685e37173857b815c26d9a3e9222c194c69007be43c6a4d","source_sha256":"9324021d5d88aeb4ba8f52dd225321bbc64ccc52af0270f9c1b26f1be18ed8ea","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_a4bf287e6c75ef47a792e631"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":910,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"action","source_fingerprint":"adc87dce69568286f1d3d0d3393ecda135dcd50584fd5dc85d23aa6b8a37f52c","unstructured":"no","targets":["method_input:monitor#/methods/monitor/args/$defs/OvsdbMonitorSelect/properties/delete","method_input:monitor_cond#/methods/monitor_cond/args/$defs/OvsdbMonitorSelect/properties/delete"]},
"group#256f563f8c47c1bd88a09ddb1afbb137c40f8673d5c041ba1508778397d0c89c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"256f563f8c47c1bd88a09ddb1afbb137c40f8673d5c041ba1508778397d0c89c","unstructured":"no","targets":["method_input:monitor#/methods/monitor/args/$defs/OvsdbMonitorSelect/properties/modify","method_input:monitor_cond#/methods/monitor_cond/args/$defs/OvsdbMonitorSelect/properties/modify"]},
"group#89549cb926a64c0b23f39602cfb1cbbcd4926be06a4ce7d31e417c2804773037":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"89549cb926a64c0b23f39602cfb1cbbcd4926be06a4ce7d31e417c2804773037","unstructured":"yes","targets":["method_input:create_bridge#/methods/create_bridge/args/properties/name"]},
"group#7039f41f0c62bd39118dfe1200b35c6e2a39f745f18359e4935afc44319d2526":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"7039f41f0c62bd39118dfe1200b35c6e2a39f745f18359e4935afc44319d2526","unstructured":"yes","targets":["method_input:create_bridge#/methods/create_bridge/args/properties/datapath_type"]},
"group#39732dedb112b530c6ea279b97ebd4ac299967832695470667c256f597730bf0":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"39732dedb112b530c6ea279b97ebd4ac299967832695470667c256f597730bf0","unstructured":"yes","targets":["method_input:create_bridge#/methods/create_bridge/args/properties/fail_mode"]},
"group#be1f13f5c4ae51cc34684931fe7191925e1323238798949ccf947536f514320f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[30,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"be1f13f5c4ae51cc34684931fe7191925e1323238798949ccf947536f514320f","unstructured":"no","targets":["method_input:create_bridge#/methods/create_bridge/args/properties/stp_enable"]},
"group#4339769462ae4140697805c6a05d3c0d2fc5dc95118ea359e43888cdf5dfd769":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4339769462ae4140697805c6a05d3c0d2fc5dc95118ea359e43888cdf5dfd769","unstructured":"yes","targets":["method_input:delete_bridge#/methods/delete_bridge/args/properties/name"]},
"group#0a34b7596cbc9fdc6c846ebf4297a562c7e46e2f76ade5c284cab1c1a1282cc5":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0a34b7596cbc9fdc6c846ebf4297a562c7e46e2f76ade5c284cab1c1a1282cc5","unstructured":"yes","targets":["method_input:add_port#/methods/add_port/args/properties/port"]},
"group#fefd7884c402ada329a3a3b37434722ef195ca9299f71857dc3c49243652b7fa":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fefd7884c402ada329a3a3b37434722ef195ca9299f71857dc3c49243652b7fa","unstructured":"yes","targets":["method_input:add_port#/methods/add_port/args/properties/interface"]},
"group#ec262bc9c4194e2b59d9c3ee35b1010dfb031eb3800847d7f0a12208518c08e8":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"ec262bc9c4194e2b59d9c3ee35b1010dfb031eb3800847d7f0a12208518c08e8","unstructured":"no","targets":["method_input:add_port#/methods/add_port/args/properties/tag"]},
"group#ff8a59c05f02f42db5c27e0664b90b1ad70bb5b34ec5b5c4438f6441128c93d4":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ff8a59c05f02f42db5c27e0664b90b1ad70bb5b34ec5b5c4438f6441128c93d4","unstructured":"yes","targets":["method_input:remove_port#/methods/remove_port/args/properties/port"]},
"group#8e89afacc54897dbfd1bd7ea3a0f30c2c5e59fa6c36aa8b9e468f01913ea6a54":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8e89afacc54897dbfd1bd7ea3a0f30c2c5e59fa6c36aa8b9e468f01913ea6a54","unstructured":"yes","targets":["state#/fields/monitors"]},
"group#6bee47b82420aea75cfbc9185c301f242300adc720ca718171ad6b7013548293":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"structural_metadata","ip":[10,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"6bee47b82420aea75cfbc9185c301f242300adc720ca718171ad6b7013548293","unstructured":"yes","targets":["state#/fields/monitors/field_type/array/object/projection_key"]},
"group#0a145897a18bc26e609231f9d85e890ab4323dbc14c6418dcb6ec5929af3f4ba":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"infrastructure","ip":[10,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0a145897a18bc26e609231f9d85e890ab4323dbc14c6418dcb6ec5929af3f4ba","unstructured":"yes","targets":["method_result:monitor#/methods/monitor/returns/$defs/OvsdbMonitorTable/properties/name","method_result:monitor_cond#/methods/monitor_cond/returns/$defs/OvsdbMonitorTable/properties/name"]},
"group#e7ec194caeb62ac6e174046c31e3da4619c3421d74d84785e0a27a440bb2e3f0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"infrastructure","ip":[10,990],"pii":[210,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e7ec194caeb62ac6e174046c31e3da4619c3421d74d84785e0a27a440bb2e3f0","unstructured":"yes","targets":["method_result:monitor#/methods/monitor/returns/$defs/OvsdbMonitorTable/properties/rows","method_result:monitor_cond#/methods/monitor_cond/returns/$defs/OvsdbMonitorTable/properties/rows"]},
"group#b92ea0902017c873c65419ad8ac9f66767a6e7f3ee656df02a8dfbcf1277d94f":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_17","chunk_sha256":"bbe4a7bb9b405dc466cb0ac8d3a7ed8f81a093fa42b862d6b9b7be754b29083b","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"b92ea0902017c873c65419ad8ac9f66767a6e7f3ee656df02a8dfbcf1277d94f","unstructured":"yes","targets":["method_result:monitor#/methods/monitor/returns/$defs/OvsdbMonitorRow/properties/uuid","method_result:monitor_cond#/methods/monitor_cond/returns/$defs/OvsdbMonitorRow/properties/uuid"]},
"group#17ed49458e2350bf78a35c1c4f1ac0cf5533ad95111851c5a91f25008ccde740":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[10,990],"pii":[140,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"17ed49458e2350bf78a35c1c4f1ac0cf5533ad95111851c5a91f25008ccde740","unstructured":"yes","targets":["method_result:monitor#/methods/monitor/returns/$defs/OvsdbMonitorRow/properties/columns","method_result:monitor_cond#/methods/monitor_cond/returns/$defs/OvsdbMonitorRow/properties/columns"]},
"group#97a2c1a4e182baaf1003a044e5c3b71ba3bef153e4c355831b0594bd7b409f63":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"infrastructure","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"97a2c1a4e182baaf1003a044e5c3b71ba3bef153e4c355831b0594bd7b409f63","unstructured":"yes","targets":["method_result:monitor#/methods/monitor/returns/$defs/OvsdbMonitorColumn/properties/name","method_result:monitor_cond#/methods/monitor_cond/returns/$defs/OvsdbMonitorColumn/properties/name"]},
"group#710dbd8347eba2df74472224f3c24209725afe7c3e9d24534368af23c28febac":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[30,970],"pii":[250,750]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"710dbd8347eba2df74472224f3c24209725afe7c3e9d24534368af23c28febac","unstructured":"yes","targets":["method_result:monitor#/methods/monitor/returns/$defs/OvsdbMonitorColumn/properties/value","method_result:monitor_cond#/methods/monitor_cond/returns/$defs/OvsdbMonitorColumn/properties/value"]},
"group#c811f017e3b2417ec163e3247bb0959377e767efc9cafa611df881cea1532415":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[20,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"c811f017e3b2417ec163e3247bb0959377e767efc9cafa611df881cea1532415","unstructured":"no","targets":["state#/fields/bridges/field_type/array/object/datapath_type"]},
"group#e1ef7ecfe0a4f0d970e989633af3dbc8e82edd3b5f85078a15c5fe350ad0e2f5":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_501fd17bf51db5d87b4098e1_structured-v2_4324","chunk_sha256":"3975500353f832f7c410db03465d8e7805f4262515210f19366ea8cd9752c64e","source_sha256":"315eab4d8dab69940b20f818f476416be8b990eb18233a0e761b3126a53da626","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_501fd17bf51db5d87b4098e1"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"e1ef7ecfe0a4f0d970e989633af3dbc8e82edd3b5f85078a15c5fe350ad0e2f5","unstructured":"no","targets":["state#/fields/bridges/field_type/array/object/fail_mode"]},
"group#aac02ae10b122b57c272a15368b096298b1fbea671dddc009f659f2bd0844550":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"aac02ae10b122b57c272a15368b096298b1fbea671dddc009f659f2bd0844550","unstructured":"unresolved","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/interfaces/field_type/array/object/type"]},
"group#2a05c102e8e0c579669edaa526df316be1c6fd7a17d8bf872b3fd285e1289a18":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[30,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2a05c102e8e0c579669edaa526df316be1c6fd7a17d8bf872b3fd285e1289a18","unstructured":"yes","targets":["state#/fields/bridges"]},
"group#18a7a2f1a221409ffce370432314860411cd851d2ac24b010d8c401563a7e20e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"infrastructure","ip":[20,990],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"18a7a2f1a221409ffce370432314860411cd851d2ac24b010d8c401563a7e20e","unstructured":"yes","targets":["state#/fields/bridges/field_type/array"]},
"group#a4a4a2a4087fe01581eb9f06dfe915085cfbcddbd83901e0b6d3f4a6a9b0d1e0":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a4a4a2a4087fe01581eb9f06dfe915085cfbcddbd83901e0b6d3f4a6a9b0d1e0","unstructured":"no","targets":["state#/fields/bridges/field_type/array/object/mcast_snooping_enable"]},
"group#bff870223bce2efd0197f0165477f1233c6705ba705ad521c73be1921ea3eb33":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[20,980],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"bff870223bce2efd0197f0165477f1233c6705ba705ad521c73be1921ea3eb33","unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/name"]},
"group#ac08d870278585a869a465763ed236769dcd7d1e63103a0c2277457691a782a3":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[70,930],"pii":[180,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"ac08d870278585a869a465763ed236769dcd7d1e63103a0c2277457691a782a3","unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/other_config"]},
"group#52e39190de25f55ff4f03252aeb673333ccb94318fb4f3dde143a02a3f977655":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[50,950],"pii":[260,740]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"52e39190de25f55ff4f03252aeb673333ccb94318fb4f3dde143a02a3f977655","unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/other_config/field_type/map"]},
"group#9734f1d02237b4ba5eb03c0a59a4e1cfbf16dbf7573a4695670c179f07e45397":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"infrastructure","ip":[30,970],"pii":[170,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9734f1d02237b4ba5eb03c0a59a4e1cfbf16dbf7573a4695670c179f07e45397","unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/other_config/field_type/map/@key"]},
"group#4f34dd7f7fcdaa3300cc4864652f1aece24537754950533266dba4f48d10da5b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4f34dd7f7fcdaa3300cc4864652f1aece24537754950533266dba4f48d10da5b","unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/ports"]},
"group#c42bd149e0d02e63f9c084d3b779a761a50a64afe91b084d24ea605e4103b913":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c42bd149e0d02e63f9c084d3b779a761a50a64afe91b084d24ea605e4103b913","unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array"]},
"group#e4fa74ed8c2ad60319ec0f230c83529c7c0138c9735ee98ba7e5c97132889a15":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"e4fa74ed8c2ad60319ec0f230c83529c7c0138c9735ee98ba7e5c97132889a15","unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/bond_mode"]},
"group#6ccf6a82b83ee2bf826a8511bba228e01bba484f6f493c242dcf9af704c13983":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6ccf6a82b83ee2bf826a8511bba228e01bba484f6f493c242dcf9af704c13983","unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/interfaces"]},
"group#3fbbb81ad030e7077095bd6d0dee4c29e5d1b647b8396de9087817953bb87c70":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"infrastructure","ip":[10,990],"pii":[220,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3fbbb81ad030e7077095bd6d0dee4c29e5d1b647b8396de9087817953bb87c70","unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/interfaces/field_type/array"]},
"group#a5c7574beef03fad5b118a061650e29c806916351e698fd7a091eda66b799aa4":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a5c7574beef03fad5b118a061650e29c806916351e698fd7a091eda66b799aa4","unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/interfaces/field_type/array/object/admin_state"]},
"group#dfa6921b3c21461f5bb86f72fc17750a92d6514b14a6dfd11cad033c420e8076":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"dfa6921b3c21461f5bb86f72fc17750a92d6514b14a6dfd11cad033c420e8076","unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/interfaces/field_type/array/object/link_state"]},
"group#ab6e7d8a34e484e1b427caf934f5a25aa16feb26c6c59e9c7cac463ea9a8f908":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[0,1000],"pii":[220,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ab6e7d8a34e484e1b427caf934f5a25aa16feb26c6c59e9c7cac463ea9a8f908","unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/interfaces/field_type/array/object/mac"]},
"group#2c6e635e8aab4e5a996f4e1ec9551ff74f0816c58bd4c4cb37b7de82f082712e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[200,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2c6e635e8aab4e5a996f4e1ec9551ff74f0816c58bd4c4cb37b7de82f082712e","unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/interfaces/field_type/array/object/mac_in_use"]},
"group#5a4ee03ffba2a564191b0725e9dadd0af75f88c1f4f2ff1fcc4064160cb2fdc2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5a4ee03ffba2a564191b0725e9dadd0af75f88c1f4f2ff1fcc4064160cb2fdc2","unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/interfaces/field_type/array/object/name"]},
"group#791f6f025e1db523c2dce863df89f4b39e36367b37a8962455c5433eceb18cea":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[40,960],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"791f6f025e1db523c2dce863df89f4b39e36367b37a8962455c5433eceb18cea","unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/interfaces/field_type/array/object/options"]},
"group#8e142177e634364bf2796971ba8dd7f3debd9ab269e21d2e40a36d02c954a058":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[40,960],"pii":[150,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8e142177e634364bf2796971ba8dd7f3debd9ab269e21d2e40a36d02c954a058","unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/interfaces/field_type/array/object/options/field_type/map"]},
"group#3a2d4f2a08dd329b547a93253bea3c57f6f2a3b21180596472171279127ace5b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[20,980],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3a2d4f2a08dd329b547a93253bea3c57f6f2a3b21180596472171279127ace5b","unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/interfaces/field_type/array/object/options/field_type/map/@key"]},
"group#68d43822270b7f43879308ba7ee8f0cbe6a0e9aefeba0db2ff44b887ae8b8e1d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"68d43822270b7f43879308ba7ee8f0cbe6a0e9aefeba0db2ff44b887ae8b8e1d","unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/name"]},
"group#b8e043d6df87ad6de0ba7dd50c06e5915d2fa242c625d0aa253902e1253ad28f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b8e043d6df87ad6de0ba7dd50c06e5915d2fa242c625d0aa253902e1253ad28f","unstructured":"unresolved","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/tag"]},
"group#0b7c32c46e3421eea487404fdbb1e83a006e634545a92f0b66b78d46b853f5fe":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0b7c32c46e3421eea487404fdbb1e83a006e634545a92f0b66b78d46b853f5fe","unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/trunks"]},
"group#ac6b21e71f8b143aefcd07ea634961e8308d4a135e236e8b78057833a57bc946":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ac6b21e71f8b143aefcd07ea634961e8308d4a135e236e8b78057833a57bc946","unstructured":"unresolved","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/trunks/field_type/array"]},
"group#557f323cefa2e2201f4f3938ab1946525ab2f3c3263291f656ca2478ccdc3fbf":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"557f323cefa2e2201f4f3938ab1946525ab2f3c3263291f656ca2478ccdc3fbf","unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/vlan_mode"]},
"group#b99a8c75e3a947e389b516e1e6de02678f5d63d1ae5c691809a4808ce48b6d29":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"infrastructure","ip":[0,1000],"pii":[10,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"b99a8c75e3a947e389b516e1e6de02678f5d63d1ae5c691809a4808ce48b6d29","unstructured":"no","targets":["state#/fields/bridges/field_type/array/object/stp_enable"]},
"group#bf2359358d4000848ddd8d2b78d94ffdc76995520c68d7a68e3805566ce0c925":{"direct_pii":"unresolved","domain":"observability","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"bf2359358d4000848ddd8d2b78d94ffdc76995520c68d7a68e3805566ce0c925","unstructured":"yes","targets":["state#/fields/monitors/field_type/array"]},
"group#39185db9f6521c48f650d018cb00bddbcce7cd8bce0dd3d896d9166479a8970f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"39185db9f6521c48f650d018cb00bddbcce7cd8bce0dd3d896d9166479a8970f","unstructured":"no","targets":["state#/fields/monitors/field_type/array/object/active"]},
"group#329a046cc43107226c2ac12920e02603b9fe94121f0bb5d2e926cc068911c533":{"direct_pii":"unresolved","domain":"observability","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[10,990],"pii":[150,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"329a046cc43107226c2ac12920e02603b9fe94121f0bb5d2e926cc068911c533","unstructured":"yes","targets":["state#/fields/monitors/field_type/array/object/error"]},
"group#025411bfdbcd79091363739b42bf182375542ca1f2413432e72bb27eb9d7947b":{"direct_pii":"no","domain":"observability","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_12727","chunk_sha256":"8e7eee95e7f38abe5751666843fa0f34a039c58379ad7e30ac685e7591f5c438","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":930,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"025411bfdbcd79091363739b42bf182375542ca1f2413432e72bb27eb9d7947b","unstructured":"yes","targets":["state#/fields/monitors/field_type/array/object/method"]},
"group#3b3d6cb4413f037f4f224aeb930b3081f9e9271f2608ff470faf9eef25216125":{"direct_pii":"unresolved","domain":"observability","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"3b3d6cb4413f037f4f224aeb930b3081f9e9271f2608ff470faf9eef25216125","unstructured":"yes","targets":["state#/fields/monitors/field_type/array/object/monitor_id"]},
"group#308cfb463453d603ae3b242cf67b58f0b7c20a98572df6aa84490c1d1587916f":{"direct_pii":"unresolved","domain":"observability","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"308cfb463453d603ae3b242cf67b58f0b7c20a98572df6aa84490c1d1587916f","unstructured":"no","targets":["state#/fields/monitors/field_type/array/object/sequence"]},
"group#debc2da74aaff486d85892519c50e1d10522bf42b1d5bee75e4d94784f601f14":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"debc2da74aaff486d85892519c50e1d10522bf42b1d5bee75e4d94784f601f14","unstructured":"yes","targets":["state#/fields/monitors/field_type/array/object/tables"]},
"group#923e7be1dda8c2c48966dbc07d406a0166bd76f90358f228a711abf5a746fcbf":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"923e7be1dda8c2c48966dbc07d406a0166bd76f90358f228a711abf5a746fcbf","unstructured":"yes","targets":["state#/fields/monitors/field_type/array/object/tables/field_type/array"]},
"group#81b6216aedaf6fe76f1bc41d8e612286f2274d4e9858049cbf0bba966da13851":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"infrastructure","ip":[30,980],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"81b6216aedaf6fe76f1bc41d8e612286f2274d4e9858049cbf0bba966da13851","unstructured":"yes","targets":["state#/fields/monitors/field_type/array/object/tables/field_type/array/object/name"]},
"group#04bee315f1e5e7945c244bf3e9a7db427c9defc5042bb4f5d18b80a4dc36f14a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"infrastructure","ip":[20,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"04bee315f1e5e7945c244bf3e9a7db427c9defc5042bb4f5d18b80a4dc36f14a","unstructured":"yes","targets":["state#/fields/monitors/field_type/array/object/tables/field_type/array/object/rows"]},
"group#2f1962cb555400f184b06deccea111e9d9a2401457ee00b68d4527c7132d6091":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[20,980],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2f1962cb555400f184b06deccea111e9d9a2401457ee00b68d4527c7132d6091","unstructured":"yes","targets":["state#/fields/monitors/field_type/array/object/tables/field_type/array/object/rows/field_type/array"]},
"group#617b25548f8464f2a4369cb8b68d5bbcbd59ec6e45fff0e3283edeea5aac4c3e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[20,980],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"617b25548f8464f2a4369cb8b68d5bbcbd59ec6e45fff0e3283edeea5aac4c3e","unstructured":"yes","targets":["state#/fields/monitors/field_type/array/object/tables/field_type/array/object/rows/field_type/array/object/columns"]},
"group#55275ccaa5c63ba76c6d9982509e7abceb20248a323a0a7e930e2e05935d4aa8":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"infrastructure","ip":[20,980],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"55275ccaa5c63ba76c6d9982509e7abceb20248a323a0a7e930e2e05935d4aa8","unstructured":"yes","targets":["state#/fields/monitors/field_type/array/object/tables/field_type/array/object/rows/field_type/array/object/columns/field_type/array"]},
"group#20b0f8d4c629277f3d28b91facb6203410f8de3efbe3ebb219fe6849d5938055":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"infrastructure","ip":[30,970],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"20b0f8d4c629277f3d28b91facb6203410f8de3efbe3ebb219fe6849d5938055","unstructured":"yes","targets":["state#/fields/monitors/field_type/array/object/tables/field_type/array/object/rows/field_type/array/object/columns/field_type/array/object/name"]},
"group#c8be74978050fc15ac2891275e12b29bbba4a927432aec9a3a0f55ad04d2ad92":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"infrastructure","ip":[40,960],"pii":[230,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"c8be74978050fc15ac2891275e12b29bbba4a927432aec9a3a0f55ad04d2ad92","unstructured":"yes","targets":["state#/fields/monitors/field_type/array/object/tables/field_type/array/object/rows/field_type/array/object/columns/field_type/array/object/value"]},
"group#a0f54c7f6be1ea1c98684bac342607f0144371aaa800f725faf786f31b3c66b3":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_375","chunk_sha256":"bbe4a7bb9b405dc466cb0ac8d3a7ed8f81a093fa42b862d6b9b7be754b29083b","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":560,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"a0f54c7f6be1ea1c98684bac342607f0144371aaa800f725faf786f31b3c66b3","unstructured":"unresolved","targets":["state#/fields/monitors/field_type/array/object/tables/field_type/array/object/rows/field_type/array/object/uuid"]},
"group#d289330a0e8011e191de0f5e3103f3cc55adda5902b4deeea10cfd2c3e68f4c8":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"code_schema","ip":[30,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d289330a0e8011e191de0f5e3103f3cc55adda5902b4deeea10cfd2c3e68f4c8","unstructured":"yes","targets":["method_input:add_port#/methods/add_port/args"]},
"group#8424159c78a80aa1a0948a4b46c0ec6d27471567ef7a9418e59dc917e0f3f771":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8424159c78a80aa1a0948a4b46c0ec6d27471567ef7a9418e59dc917e0f3f771","unstructured":"yes","targets":["method_input:add_port#/methods/add_port/args/properties/bridge"]},
"group#8655f145295e6aa219b1e92fded1306972570979e28789ba3c062be02a4514dc":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8655f145295e6aa219b1e92fded1306972570979e28789ba3c062be02a4514dc","unstructured":"yes","targets":["method_result:add_port#/methods/add_port/returns"]},
"group#8ba15716af1b9d4d14fa94b6d2a9288eddbf6880f1385791d2da63e6c28021e8":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8ba15716af1b9d4d14fa94b6d2a9288eddbf6880f1385791d2da63e6c28021e8","unstructured":"yes","targets":["method_result:add_port#/methods/add_port/returns/properties/bridge"]},
"group#06befa7a840da75da1325c2daa9996731346f6a957bd9641382017dfdaddabf3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"06befa7a840da75da1325c2daa9996731346f6a957bd9641382017dfdaddabf3","unstructured":"no","targets":["method_result:add_port#/methods/add_port/returns/properties/changed"]},
"group#d3ccf0660a51057b766ae38797d7952aa1322b47c9d0389b43996a45c72a9d26":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d3ccf0660a51057b766ae38797d7952aa1322b47c9d0389b43996a45c72a9d26","unstructured":"yes","targets":["method_result:add_port#/methods/add_port/returns/properties/port"]},
"group#33c5d2e0820997a33dab93efbcdac5ffe9c461fc3e16e748061551bfe2cc0883":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"code_schema","ip":[20,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"33c5d2e0820997a33dab93efbcdac5ffe9c461fc3e16e748061551bfe2cc0883","unstructured":"yes","targets":["method_input:cancel#/methods/cancel/args"]},
"group#2299793242c22bfba8bc53676ed96305efcc721d36b7305f13ed2d27b58986ad":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"structural_metadata","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2299793242c22bfba8bc53676ed96305efcc721d36b7305f13ed2d27b58986ad","unstructured":"yes","targets":["method_input:cancel#/methods/cancel/args/properties/id"]},
"group#fe6b2f728f4ace826b226622d1c9a3249561e1aea3025a2d2c2a20ab1c357ba2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":210,"context":"code_schema","ip":[20,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"fe6b2f728f4ace826b226622d1c9a3249561e1aea3025a2d2c2a20ab1c357ba2","unstructured":"yes","targets":["method_result:cancel#/methods/cancel/returns"]},
"group#80ced9a305819d904e0198151c7f386f5609fe0e2863ab19f1e36f54bfb6e66a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"workflow_operation","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"80ced9a305819d904e0198151c7f386f5609fe0e2863ab19f1e36f54bfb6e66a","unstructured":"no","targets":["method_result:cancel#/methods/cancel/returns/properties/canceled"]},
"group#659ea5f3fec8f07bf973749db0e6f17e22885c9de91402300c91d86f5a3fa779":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"structural_metadata","ip":[10,990],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"659ea5f3fec8f07bf973749db0e6f17e22885c9de91402300c91d86f5a3fa779","unstructured":"yes","targets":["method_result:cancel#/methods/cancel/returns/properties/monitor_id"]},
"group#39a4ade7da144ee9b2e7d83652f0249e76444345d513268be8ea41132d3c2756":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"code_schema","ip":[20,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"39a4ade7da144ee9b2e7d83652f0249e76444345d513268be8ea41132d3c2756","unstructured":"yes","targets":["method_input:create_bridge#/methods/create_bridge/args"]},
"group#8d228ba6a155e9325d66d312084dbe588ac4454d263c5adb23ab2d15d9849bd7":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8d228ba6a155e9325d66d312084dbe588ac4454d263c5adb23ab2d15d9849bd7","unstructured":"yes","targets":["method_result:create_bridge#/methods/create_bridge/returns"]},
"group#4de85689e4ae7794eb9ff9be28f95b643c45807801593d9b86e32e3620c5be8c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4de85689e4ae7794eb9ff9be28f95b643c45807801593d9b86e32e3620c5be8c","unstructured":"yes","targets":["method_result:create_bridge#/methods/create_bridge/returns/properties/bridge"]},
"group#1368aa7b47c2afe0474b3847ca5675a0a15de7f35d7b2f8884f9861b7d34e89c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"1368aa7b47c2afe0474b3847ca5675a0a15de7f35d7b2f8884f9861b7d34e89c","unstructured":"no","targets":["method_result:create_bridge#/methods/create_bridge/returns/properties/changed"]},
"group#85a0ee46b88f80cdf2c67d16246e290d2f6ea5f18ec928470366e0e456fbd5b3":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"code_schema","ip":[20,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"85a0ee46b88f80cdf2c67d16246e290d2f6ea5f18ec928470366e0e456fbd5b3","unstructured":"yes","targets":["method_input:delete_bridge#/methods/delete_bridge/args"]},
"group#a7016dfa8c6676ea988723efc348dd5090cb3dd9e7fc756adc63f6b054544d49":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a7016dfa8c6676ea988723efc348dd5090cb3dd9e7fc756adc63f6b054544d49","unstructured":"yes","targets":["method_result:delete_bridge#/methods/delete_bridge/returns"]},
"group#a85eb247c42756fc98502a65d3ae92ca6352fbff05c042e1c0976ddfa3e00510":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a85eb247c42756fc98502a65d3ae92ca6352fbff05c042e1c0976ddfa3e00510","unstructured":"yes","targets":["method_result:delete_bridge#/methods/delete_bridge/returns/properties/bridge"]},
"group#d83a5170920d244b66434b6d5cfa1f8fad9a6154c787b56d1fb869a27571bd08":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[0,1000],"pii":[10,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"d83a5170920d244b66434b6d5cfa1f8fad9a6154c787b56d1fb869a27571bd08","unstructured":"no","targets":["method_result:delete_bridge#/methods/delete_bridge/returns/properties/changed"]},
"group#da39280db0adb3f5bc9e9ecc69315d96abe49c2bf9a77a7b55ee588a2b7b8a2f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"code_schema","ip":[30,980],"pii":[280,720]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"da39280db0adb3f5bc9e9ecc69315d96abe49c2bf9a77a7b55ee588a2b7b8a2f","unstructured":"yes","targets":["method_input:echo#/methods/echo/args"]},
"group#e93376ddbf112b6c16d8bee830f586fc90ba8cc93addf7d2f814f8485ccfaccb":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"code_schema","ip":[20,980],"pii":[280,720]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e93376ddbf112b6c16d8bee830f586fc90ba8cc93addf7d2f814f8485ccfaccb","unstructured":"yes","targets":["method_input:echo#/methods/echo/args/properties/params"]},
"group#b3b0ffd9e01208ca0bca96d5910514a6d4aae013b6e6df3041ca47d34eeefef2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"arbitrary_content","ip":[20,980],"pii":[190,810]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b3b0ffd9e01208ca0bca96d5910514a6d4aae013b6e6df3041ca47d34eeefef2","unstructured":"yes","targets":["method_input:echo#/methods/echo/args/properties/params/items"]},
"group#e713c2b92bad11037739fd2d438fe3a1afe18e00187b7577c9a19d44cdfc03c6":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"code_schema","ip":[30,970],"pii":[180,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e713c2b92bad11037739fd2d438fe3a1afe18e00187b7577c9a19d44cdfc03c6","unstructured":"yes","targets":["method_result:echo#/methods/echo/returns"]},
"group#627942cba58f981fc4b1cdb78c22e772d5255ed338b3e545c7a6aad9f8d4c84c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"code_schema","ip":[30,970],"pii":[260,740]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"627942cba58f981fc4b1cdb78c22e772d5255ed338b3e545c7a6aad9f8d4c84c","unstructured":"yes","targets":["method_result:echo#/methods/echo/returns/properties/params"]},
"group#3ec0c8044bb3880f5f4a608bc430c760cb28b4ec7cb12fb41417b64bab7b453b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"arbitrary_content","ip":[20,980],"pii":[340,660]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3ec0c8044bb3880f5f4a608bc430c760cb28b4ec7cb12fb41417b64bab7b453b","unstructured":"yes","targets":["method_result:echo#/methods/echo/returns/properties/params/items"]},
"group#99a7a94cbefef1318d47e3e8b32bd4f5a70d04ffcd734becd95d188158c71649":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":230,"context":"infrastructure","ip":[30,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"99a7a94cbefef1318d47e3e8b32bd4f5a70d04ffcd734becd95d188158c71649","unstructured":"yes","targets":["method_input:get_schema#/methods/get_schema/args"]},
"group#d5aa3c7d8af99efb1806cfe565698f90682fdbcd2bf23c0d23fbed593849fb3f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"infrastructure","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d5aa3c7d8af99efb1806cfe565698f90682fdbcd2bf23c0d23fbed593849fb3f","unstructured":"yes","targets":["method_input:get_schema#/methods/get_schema/args/properties/db_name"]},
"group#88c3767f71a29186ed11c4f42298675251bbc2ee897ac57e91782e8ac4c9a00d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"structural_metadata","ip":[50,960],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"88c3767f71a29186ed11c4f42298675251bbc2ee897ac57e91782e8ac4c9a00d","unstructured":"yes","targets":["method_result:get_schema#/methods/get_schema/returns"]},
"group#5374f00f48337836b02e74f7f4bc52a3592f11ec44977433256a33e2d77321e7":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"code_schema","ip":[90,920],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5374f00f48337836b02e74f7f4bc52a3592f11ec44977433256a33e2d77321e7","unstructured":"yes","targets":["method_result:get_schema#/methods/get_schema/returns/properties/schema"]},
"group#761eaa86198044b7fb03b64c39392c08729a23e5da7deda22b429688ce7bd718":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":280,"context":"code_schema","ip":[20,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"761eaa86198044b7fb03b64c39392c08729a23e5da7deda22b429688ce7bd718","unstructured":"yes","targets":["method_input:list_dbs#/methods/list_dbs/args"]},
"group#8c18c5acc2985a499a1a0ddaa9d754bf21395deafea52ad34e5292f5dc3842ca":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"infrastructure","ip":[20,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8c18c5acc2985a499a1a0ddaa9d754bf21395deafea52ad34e5292f5dc3842ca","unstructured":"yes","targets":["method_result:list_dbs#/methods/list_dbs/returns"]},
"group#65d7cf6763ea8aa1ec4936ba29b3bb3d932469b1fde476bbdc7019de2dfc27ab":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"65d7cf6763ea8aa1ec4936ba29b3bb3d932469b1fde476bbdc7019de2dfc27ab","unstructured":"yes","targets":["method_result:list_dbs#/methods/list_dbs/returns/properties/databases"]},
"group#59434743db6b83312710edb22cb389e3080f1169dc1dff9ca20097f23ce76161":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"59434743db6b83312710edb22cb389e3080f1169dc1dff9ca20097f23ce76161","unstructured":"yes","targets":["method_result:list_dbs#/methods/list_dbs/returns/properties/databases/items"]},
"group#d8968731c8dbfecc33853b0913a58d453df1bc2962cbdd8940b6ba0e7a63c752":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d8968731c8dbfecc33853b0913a58d453df1bc2962cbdd8940b6ba0e7a63c752","unstructured":"unresolved","targets":["method_input:lock#/methods/lock/args"]},
"group#af3559f6c06864083ea8d85a97c7d9e2ac0225c5d14a2e74bef5302e09b357a9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"af3559f6c06864083ea8d85a97c7d9e2ac0225c5d14a2e74bef5302e09b357a9","unstructured":"yes","targets":["method_input:lock#/methods/lock/args/properties/lock_id"]},
"group#5f3d1c518cb66c206cd6405e96cc055ab92c642acf3ce7cd3a0fa6f05521b612":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5f3d1c518cb66c206cd6405e96cc055ab92c642acf3ce7cd3a0fa6f05521b612","unstructured":"unresolved","targets":["method_result:lock#/methods/lock/returns"]},
"group#91af72bc9a331be3a3201e5af3bf1e6b09d36199fe4bb18188da28fc55ac152d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"91af72bc9a331be3a3201e5af3bf1e6b09d36199fe4bb18188da28fc55ac152d","unstructured":"yes","targets":["method_result:lock#/methods/lock/returns/properties/lock_id"]},
"group#3eb5c940b3a8483b226f5ee805b41d496060b8ebbf6de63bde3970fea68cfde8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3eb5c940b3a8483b226f5ee805b41d496060b8ebbf6de63bde3970fea68cfde8","unstructured":"no","targets":["method_result:lock#/methods/lock/returns/properties/locked"]},
"group#10579dabe32ebe9ac8497bd61d2484e975190b65a782d2f214732c362bd48280":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"10579dabe32ebe9ac8497bd61d2484e975190b65a782d2f214732c362bd48280","unstructured":"no","targets":["method_result:lock#/methods/lock/returns/properties/queued"]},
"group#d00879c31549d8d18fa5ea406b5b55ba5d97e06da293e349808fa7a2168a6df6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"infrastructure","ip":[20,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d00879c31549d8d18fa5ea406b5b55ba5d97e06da293e349808fa7a2168a6df6","unstructured":"unresolved","targets":["method_input:monitor#/methods/monitor/args"]},
"group#f2ec6fbec1593b9cc8e09775ea99d5b104349409321b8b15c40939eb96f5a9c5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"code_schema","ip":[30,980],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f2ec6fbec1593b9cc8e09775ea99d5b104349409321b8b15c40939eb96f5a9c5","unstructured":"unresolved","targets":["method_input:monitor#/methods/monitor/args/$defs/OvsdbMonitorRequest","method_input:monitor_cond#/methods/monitor_cond/args/$defs/OvsdbMonitorRequest"]},
"group#d7c72ecbae8e4f44a61b05153713a4ff5cf953d6465fb9396bf579b7672e93d7":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"code_schema","ip":[20,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d7c72ecbae8e4f44a61b05153713a4ff5cf953d6465fb9396bf579b7672e93d7","unstructured":"no","targets":["method_input:monitor#/methods/monitor/args/$defs/OvsdbMonitorRequest/additionalProperties","method_input:monitor_cond#/methods/monitor_cond/args/$defs/OvsdbMonitorRequest/additionalProperties"]},
"group#13704461faa23bebf8a181f0de0554d98841c3148d7599e7d309e55f0bf0e43c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"infrastructure","ip":[20,980],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"13704461faa23bebf8a181f0de0554d98841c3148d7599e7d309e55f0bf0e43c","unstructured":"yes","targets":["method_input:monitor#/methods/monitor/args/$defs/OvsdbMonitorRequest/properties/columns/items","method_input:monitor_cond#/methods/monitor_cond/args/$defs/OvsdbMonitorRequest/properties/columns/items"]},
"group#3214c90bda784a3712b257756aef516d12543c5669d14b88b2331433dbd91be4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"code_schema","ip":[20,980],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3214c90bda784a3712b257756aef516d12543c5669d14b88b2331433dbd91be4","unstructured":"unresolved","targets":["method_input:monitor#/methods/monitor/args/$defs/OvsdbMonitorRequest/properties/select/anyOf/0","method_input:monitor_cond#/methods/monitor_cond/args/$defs/OvsdbMonitorRequest/properties/select/anyOf/0"]},
"group#f743472ea778166dd8b28c8044194b98f1f50532d000dcd610166b686f27cf8c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"code_schema","ip":[20,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f743472ea778166dd8b28c8044194b98f1f50532d000dcd610166b686f27cf8c","unstructured":"no","targets":["method_input:monitor#/methods/monitor/args/$defs/OvsdbMonitorRequest/properties/select/anyOf/1","method_input:monitor_cond#/methods/monitor_cond/args/$defs/OvsdbMonitorRequest/properties/select/anyOf/1"]},
"group#62ccd6cd142b7fb043d39f47b9e44e46d066e6ee42515d157449a21ec4513164":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"infrastructure","ip":[30,970],"pii":[320,680]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"62ccd6cd142b7fb043d39f47b9e44e46d066e6ee42515d157449a21ec4513164","unstructured":"yes","targets":["method_input:monitor#/methods/monitor/args/$defs/OvsdbMonitorRequest/properties/where/items","method_input:monitor_cond#/methods/monitor_cond/args/$defs/OvsdbMonitorRequest/properties/where/items"]},
"group#b6319e5ff9a299132cea198cac91b0343fccbbe2b1eb262171364168c906c3c4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"code_schema","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b6319e5ff9a299132cea198cac91b0343fccbbe2b1eb262171364168c906c3c4","unstructured":"unresolved","targets":["method_input:monitor#/methods/monitor/args/$defs/OvsdbMonitorSelect","method_input:monitor_cond#/methods/monitor_cond/args/$defs/OvsdbMonitorSelect"]},
"group#5e4008679dcdf1f4eee5a7e8a4058b661cdf8e72701c7be83609f684b64cd816":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"code_schema","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5e4008679dcdf1f4eee5a7e8a4058b661cdf8e72701c7be83609f684b64cd816","unstructured":"no","targets":["method_input:monitor#/methods/monitor/args/$defs/OvsdbMonitorSelect/additionalProperties","method_input:monitor_cond#/methods/monitor_cond/args/$defs/OvsdbMonitorSelect/additionalProperties"]},
"group#5cde6af532c9b399b5d156125a9bb38035d086291191efd2ace0378b8e853783":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"infrastructure","ip":[20,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5cde6af532c9b399b5d156125a9bb38035d086291191efd2ace0378b8e853783","unstructured":"yes","targets":["method_input:monitor#/methods/monitor/args/properties/db_name"]},
"group#10d919649de205ec81909ff8ceb060d6d8218e48615eb38e7bfd106590692f8a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"structural_metadata","ip":[10,990],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"10d919649de205ec81909ff8ceb060d6d8218e48615eb38e7bfd106590692f8a","unstructured":"yes","targets":["method_input:monitor#/methods/monitor/args/properties/monitor_id"]},
"group#76ac9e264b736c433b096ce553795afdffed5c8c96d3109aa8fa403600833edb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"infrastructure","ip":[20,990],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"76ac9e264b736c433b096ce553795afdffed5c8c96d3109aa8fa403600833edb","unstructured":"yes","targets":["method_input:monitor#/methods/monitor/args/properties/monitor_requests"]},
"group#c62839c84f91e2d7cf52c5e1d8a16528a280e18fbd5b6eb008e9314235ac9a7e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"infrastructure","ip":[20,990],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c62839c84f91e2d7cf52c5e1d8a16528a280e18fbd5b6eb008e9314235ac9a7e","unstructured":"unresolved","targets":["method_input:monitor#/methods/monitor/args/properties/monitor_requests/additionalProperties"]},
"group#0f3f6a154fddcdf6a32b86566b5d79426403ed0b9342b4bfcaeb934a21172307":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"infrastructure","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0f3f6a154fddcdf6a32b86566b5d79426403ed0b9342b4bfcaeb934a21172307","unstructured":"unresolved","targets":["method_input:monitor#/methods/monitor/args/properties/monitor_requests/additionalProperties/items"]},
"group#2fdb66174a632cba31a1a55a832be4e0a033c25b384ce3e8a6e1973d6d6d06a2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"infrastructure","ip":[30,980],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2fdb66174a632cba31a1a55a832be4e0a033c25b384ce3e8a6e1973d6d6d06a2","unstructured":"yes","targets":["method_result:monitor#/methods/monitor/returns"]},
"group#700850a6e8043133fae3721baea58176774cd0f8da5527d359ac07c383cd9b20":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"code_schema","ip":[20,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"700850a6e8043133fae3721baea58176774cd0f8da5527d359ac07c383cd9b20","unstructured":"yes","targets":["method_result:monitor#/methods/monitor/returns/$defs/OvsdbMonitorColumn","method_result:monitor_cond#/methods/monitor_cond/returns/$defs/OvsdbMonitorColumn"]},
"group#4d4b66adc722a1e25355b847b8fad270585d97846d9b771271423322cb0d5a97":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"code_schema","ip":[20,990],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4d4b66adc722a1e25355b847b8fad270585d97846d9b771271423322cb0d5a97","unstructured":"yes","targets":["method_result:monitor#/methods/monitor/returns/$defs/OvsdbMonitorRow","method_result:monitor_cond#/methods/monitor_cond/returns/$defs/OvsdbMonitorRow"]},
"group#7794aa34343d818fe0ecad83084b64c1a1d82e0926269c613a90f708b2adbc76":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"infrastructure","ip":[20,980],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7794aa34343d818fe0ecad83084b64c1a1d82e0926269c613a90f708b2adbc76","unstructured":"yes","targets":["method_result:monitor#/methods/monitor/returns/$defs/OvsdbMonitorRow/properties/columns/items","method_result:monitor_cond#/methods/monitor_cond/returns/$defs/OvsdbMonitorRow/properties/columns/items"]},
"group#bac101b4b85f65fbe00db38b7424af4b2e772bd55647b73b09338d719bf1d228":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"code_schema","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"bac101b4b85f65fbe00db38b7424af4b2e772bd55647b73b09338d719bf1d228","unstructured":"yes","targets":["method_result:monitor#/methods/monitor/returns/$defs/OvsdbMonitorTable","method_result:monitor_cond#/methods/monitor_cond/returns/$defs/OvsdbMonitorTable"]},
"group#60e8b50511575d5f162352abb175ebcd6a9deb1d403b6b4d74de9b473c41e526":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"infrastructure","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"60e8b50511575d5f162352abb175ebcd6a9deb1d403b6b4d74de9b473c41e526","unstructured":"yes","targets":["method_result:monitor#/methods/monitor/returns/$defs/OvsdbMonitorTable/properties/rows/items","method_result:monitor_cond#/methods/monitor_cond/returns/$defs/OvsdbMonitorTable/properties/rows/items"]},
"group#f838596e9edc86d2a147a750bf70dc1f44422dbc9095ab252e83c4ae4b516755":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"structural_metadata","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"f838596e9edc86d2a147a750bf70dc1f44422dbc9095ab252e83c4ae4b516755","unstructured":"yes","targets":["method_result:monitor#/methods/monitor/returns/properties/method"]},
"group#55366c1e02bb61aae71f4310b9ceab8479b9d1c6a671382b591e86a0f845f4ac":{"direct_pii":"unresolved","domain":"observability","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"structural_metadata","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"55366c1e02bb61aae71f4310b9ceab8479b9d1c6a671382b591e86a0f845f4ac","unstructured":"yes","targets":["method_result:monitor#/methods/monitor/returns/properties/monitor_id"]},
"group#3b66e76be22213119bafa8d147bf47af3fc43ad1513635af000a921733444e8b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"structural_metadata","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3b66e76be22213119bafa8d147bf47af3fc43ad1513635af000a921733444e8b","unstructured":"no","targets":["method_result:monitor#/methods/monitor/returns/properties/sequence"]},
"group#93c9be4b96c34c8cc1d15e7e3a568bd6a6ce61a3c768431a827767c2db19103f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"93c9be4b96c34c8cc1d15e7e3a568bd6a6ce61a3c768431a827767c2db19103f","unstructured":"yes","targets":["method_result:monitor#/methods/monitor/returns/properties/tables"]},
"group#60559ffff8317d5d45ae22ffbbbe6cb2a4cde10bbc09609fb454c37115520444":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"60559ffff8317d5d45ae22ffbbbe6cb2a4cde10bbc09609fb454c37115520444","unstructured":"yes","targets":["method_result:monitor#/methods/monitor/returns/properties/tables/items"]},
"group#9b9cbdcae21ea758f0d2097951c97867e5b1162d1ede26af0749c435b5ae3edf":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"infrastructure","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9b9cbdcae21ea758f0d2097951c97867e5b1162d1ede26af0749c435b5ae3edf","unstructured":"yes","targets":["method_input:monitor_cond#/methods/monitor_cond/args"]},
"group#7ef89a962b2d218b5dce58aa35994b5eaf3f75db1c2fc4513e096d425607bda3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7ef89a962b2d218b5dce58aa35994b5eaf3f75db1c2fc4513e096d425607bda3","unstructured":"yes","targets":["method_input:monitor_cond#/methods/monitor_cond/args/properties/db_name"]},
"group#5a732956a4518b01857575d0aef5d81590cb53a7fb6d780a300bd2c618941a4c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5a732956a4518b01857575d0aef5d81590cb53a7fb6d780a300bd2c618941a4c","unstructured":"yes","targets":["method_input:monitor_cond#/methods/monitor_cond/args/properties/monitor_cond_requests"]},
"group#c37e716623bd09b9036d6d3fdc53795962b6d1eb725aafddedb1520448d08132":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c37e716623bd09b9036d6d3fdc53795962b6d1eb725aafddedb1520448d08132","unstructured":"yes","targets":["method_input:monitor_cond#/methods/monitor_cond/args/properties/monitor_cond_requests/additionalProperties"]},
"group#70cb87f5c6a567f4f2160a2411b1b41a689841157f3fd3f3f8bb2d8ab80e869c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"70cb87f5c6a567f4f2160a2411b1b41a689841157f3fd3f3f8bb2d8ab80e869c","unstructured":"yes","targets":["method_input:monitor_cond#/methods/monitor_cond/args/properties/monitor_cond_requests/additionalProperties/items"]},
"group#c3145d8acea5eca5c2462401e8f76cfdb8a1c66d5d5a574f16ca2d51ed68027d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"structural_metadata","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c3145d8acea5eca5c2462401e8f76cfdb8a1c66d5d5a574f16ca2d51ed68027d","unstructured":"yes","targets":["method_input:monitor_cond#/methods/monitor_cond/args/properties/monitor_id"]},
"group#62a0ec84d8d4d2b72ac1f70efc2127150fc15b17b683c845cfcf9355e7590a42":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[20,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"62a0ec84d8d4d2b72ac1f70efc2127150fc15b17b683c845cfcf9355e7590a42","unstructured":"yes","targets":["method_result:monitor_cond#/methods/monitor_cond/returns"]},
"group#5fa8f9d5fb913bbdb10a87934d9dad9b3378145e54dae431f9eb7f30b130e4c2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"5fa8f9d5fb913bbdb10a87934d9dad9b3378145e54dae431f9eb7f30b130e4c2","unstructured":"yes","targets":["method_result:monitor_cond#/methods/monitor_cond/returns/properties/method"]},
"group#9b9aa51bddd06e5ecf2aaef5db6fa32861a5d530409bba07a3afcb7d23507196":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9b9aa51bddd06e5ecf2aaef5db6fa32861a5d530409bba07a3afcb7d23507196","unstructured":"yes","targets":["method_result:monitor_cond#/methods/monitor_cond/returns/properties/monitor_id"]},
"group#c38e924dd59d772682fa0eca738bfdf0700c47fcca59abc17bcc1e2dbc9a2e7a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"infrastructure","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c38e924dd59d772682fa0eca738bfdf0700c47fcca59abc17bcc1e2dbc9a2e7a","unstructured":"no","targets":["method_result:monitor_cond#/methods/monitor_cond/returns/properties/sequence"]},
"group#f0dc500f14bbf4d6c9c7b31a87eb049b8c0b3bbabb084d89711f4578b8c0f7af":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[20,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f0dc500f14bbf4d6c9c7b31a87eb049b8c0b3bbabb084d89711f4578b8c0f7af","unstructured":"yes","targets":["method_result:monitor_cond#/methods/monitor_cond/returns/properties/tables"]},
"group#961296e6e4c111d5292905da3540bf9d5b3c2ae1d7c9205247d7ca97afc40a9f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"infrastructure","ip":[20,980],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"961296e6e4c111d5292905da3540bf9d5b3c2ae1d7c9205247d7ca97afc40a9f","unstructured":"yes","targets":["method_result:monitor_cond#/methods/monitor_cond/returns/properties/tables/items"]},
"group#39ab417eb6b0625c6d713f4e365cd909c2d02e4f50141d2ac11c7e995a62facc":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"code_schema","ip":[20,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"39ab417eb6b0625c6d713f4e365cd909c2d02e4f50141d2ac11c7e995a62facc","unstructured":"yes","targets":["method_input:remove_port#/methods/remove_port/args"]},
"group#6e5930f7ff6622bf17038175a2a331a9eb1dcaa6d9fad5985591c7bb25fc23d5":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6e5930f7ff6622bf17038175a2a331a9eb1dcaa6d9fad5985591c7bb25fc23d5","unstructured":"yes","targets":["method_input:remove_port#/methods/remove_port/args/properties/bridge"]},
"group#35b4324f312932e1597bc671569eb2e67200c2b17cd072790100354ad72787e1":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"infrastructure","ip":[20,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"35b4324f312932e1597bc671569eb2e67200c2b17cd072790100354ad72787e1","unstructured":"yes","targets":["method_result:remove_port#/methods/remove_port/returns"]},
"group#701d5775c6238dcf09b58d8507d552bf73154a9bf065247349894a7aa4ecb2a2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[20,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"701d5775c6238dcf09b58d8507d552bf73154a9bf065247349894a7aa4ecb2a2","unstructured":"yes","targets":["method_result:remove_port#/methods/remove_port/returns/properties/bridge"]},
"group#8c563e01dedc0e95d2014e664d543dab66ceaf02dd6fc527819813728bb1f412":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"8c563e01dedc0e95d2014e664d543dab66ceaf02dd6fc527819813728bb1f412","unstructured":"no","targets":["method_result:remove_port#/methods/remove_port/returns/properties/changed"]},
"group#3915c3c682849f9a72f22c7777b2f2db151d085a840812eb1b4d1367155d4869":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3915c3c682849f9a72f22c7777b2f2db151d085a840812eb1b4d1367155d4869","unstructured":"yes","targets":["method_result:remove_port#/methods/remove_port/returns/properties/port"]},
"group#7c75b4fd1bba46d68170b9dc7e8e7a3301528b10562f3072466403b2dab34cf1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7c75b4fd1bba46d68170b9dc7e8e7a3301528b10562f3072466403b2dab34cf1","unstructured":"yes","targets":["method_input:steal#/methods/steal/args"]},
"group#5b1fa6cc254b53c230c0669312675d3230f532c0e5876faf4b47a09289ddb9ed":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5b1fa6cc254b53c230c0669312675d3230f532c0e5876faf4b47a09289ddb9ed","unstructured":"yes","targets":["method_input:steal#/methods/steal/args/properties/lock_id"]},
"group#42031b2ef655d143a131f567b6e584f7436fe4561140b972a82a049f30e45ac7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"42031b2ef655d143a131f567b6e584f7436fe4561140b972a82a049f30e45ac7","unstructured":"yes","targets":["method_result:steal#/methods/steal/returns"]},
"group#f05ed4a9a7facdd8fbef097f98be8772705fa203871d682e7f588cf829ba99d9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f05ed4a9a7facdd8fbef097f98be8772705fa203871d682e7f588cf829ba99d9","unstructured":"yes","targets":["method_result:steal#/methods/steal/returns/properties/lock_id"]},
"group#72683c90ef92c42e5f4a763a430bbc50cfd4eed2d442d04bcbfd8a5e40d9086c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"infrastructure","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"72683c90ef92c42e5f4a763a430bbc50cfd4eed2d442d04bcbfd8a5e40d9086c","unstructured":"no","targets":["method_result:steal#/methods/steal/returns/properties/locked"]},
"group#7e713cd0b31a7f304defc42435f353ff54b41366e3488cc1ac72825b3aa09b26":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7e713cd0b31a7f304defc42435f353ff54b41366e3488cc1ac72825b3aa09b26","unstructured":"no","targets":["method_result:steal#/methods/steal/returns/properties/queued"]},
"group#a5c5f2467ae60ca333682ef46c14f172ba2a40fba9478f80a30f4f27d65faf2f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"infrastructure","ip":[20,980],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a5c5f2467ae60ca333682ef46c14f172ba2a40fba9478f80a30f4f27d65faf2f","unstructured":"yes","targets":["method_input:transact#/methods/transact/args"]},
"group#9571fbe0e7337fb3d80c5b315ca0f0919ab6a2672aa40ff4bbe51b40229b780d":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"infrastructure","ip":[20,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9571fbe0e7337fb3d80c5b315ca0f0919ab6a2672aa40ff4bbe51b40229b780d","unstructured":"yes","targets":["method_input:transact#/methods/transact/args/properties/db_name"]},
"group#43cb35c35a9b7a22cc52e55f9541c356344b3454bb88bb5cccd7daea36910b4d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"infrastructure","ip":[20,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"43cb35c35a9b7a22cc52e55f9541c356344b3454bb88bb5cccd7daea36910b4d","unstructured":"yes","targets":["method_input:transact#/methods/transact/args/properties/operations"]},
"group#80cf63e55dd777cad9b1673400eb5310a0703a34d7396751d2bc305e7292d27e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[40,960],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"80cf63e55dd777cad9b1673400eb5310a0703a34d7396751d2bc305e7292d27e","unstructured":"yes","targets":["method_input:transact#/methods/transact/args/properties/operations/items"]},
"group#0166c9c8a47b594aceded523f7e0e3a420ccd2aabd48cddf332abd047e872e5c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[20,980],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0166c9c8a47b594aceded523f7e0e3a420ccd2aabd48cddf332abd047e872e5c","unstructured":"yes","targets":["method_result:transact#/methods/transact/returns"]},
"group#94a6962724c3bda9e0f72aea06fae65569b957c18fb0c4ccbb457f7e4a510175":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_489314cd0f2450476711cec5_structured-v3_50","chunk_sha256":"f4a385bb790a0f1aeaea9e02c625dc3c5e754699b65fc0b0b495e71855a05a35","source_sha256":"f53c67f5f64cc49c9b3512834d2baa2f8da841cf2cc0c361e6d77ecce0f3d077","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_complete_schema.json","version_id":"ver_489314cd0f2450476711cec5"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":760,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"94a6962724c3bda9e0f72aea06fae65569b957c18fb0c4ccbb457f7e4a510175","unstructured":"yes","targets":["method_result:transact#/methods/transact/returns/properties/results"]},
"group#60d7eb42a37ba3f7c84600a5b6d408b906237316bd96e1c8f49ea4773d71f723":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"infrastructure","ip":[30,970],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"60d7eb42a37ba3f7c84600a5b6d408b906237316bd96e1c8f49ea4773d71f723","unstructured":"yes","targets":["method_result:transact#/methods/transact/returns/properties/results/items"]},
"group#814be1fd7c838074b8b2f25ecff5ed9d09d6b97dbbe6234593e01a7f58306125":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"infrastructure","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"814be1fd7c838074b8b2f25ecff5ed9d09d6b97dbbe6234593e01a7f58306125","unstructured":"yes","targets":["method_input:unlock#/methods/unlock/args"]},
"group#b43fa57b280d50bd3e51ea608e4b228080786a7ab51dd65479f21a965e790e78":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b43fa57b280d50bd3e51ea608e4b228080786a7ab51dd65479f21a965e790e78","unstructured":"yes","targets":["method_input:unlock#/methods/unlock/args/properties/lock_id"]},
"group#272368487a853259236c0a3bdaf6a00d1a4a29e18000a86f596815bb7f2b0025":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"infrastructure","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"272368487a853259236c0a3bdaf6a00d1a4a29e18000a86f596815bb7f2b0025","unstructured":"yes","targets":["method_result:unlock#/methods/unlock/returns"]},
"group#f893264ba8ba1371f1d7b1e111bdbec3233303401bd3380d0a8ed2603328f00e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"f893264ba8ba1371f1d7b1e111bdbec3233303401bd3380d0a8ed2603328f00e","unstructured":"no","targets":["method_result:unlock#/methods/unlock/returns/properties/acquired_while_queued"]},
"group#e7d7fac9ef63ec3b77eab521ff8af5cee918d8e56573f70f24e583cc09e493d2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"infrastructure","ip":[10,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e7d7fac9ef63ec3b77eab521ff8af5cee918d8e56573f70f24e583cc09e493d2","unstructured":"yes","targets":["method_result:unlock#/methods/unlock/returns/properties/lock_id"]},
"group#ee4c7e649b27fa5cf104466972197fda38eda69abb77b71d73afe3d52d2477ef":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"ee4c7e649b27fa5cf104466972197fda38eda69abb77b71d73afe3d52d2477ef","unstructured":"no","targets":["method_result:unlock#/methods/unlock/returns/properties/stolen_before_unlock"]},
"group#317d81d784b4345577512de6d4d7e31e300c6f8a81e91a6aef8fb84f4ae4701a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"317d81d784b4345577512de6d4d7e31e300c6f8a81e91a6aef8fb84f4ae4701a","unstructured":"no","targets":["method_result:unlock#/methods/unlock/returns/properties/unlocked"]}
}"####,
    }
}
// End source-owned Jev field context.
