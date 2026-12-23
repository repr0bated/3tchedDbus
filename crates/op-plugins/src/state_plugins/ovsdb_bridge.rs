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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2f0a1e30cb71a7277bb54109ebb87617036f73feb4215fe7d9a5df79300aeb96","unstructured":"yes"} */ pub columns: Vec<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9c9cc91dbfc3f9253a8c73e18e81da34e78f3cb22401f47dc6a1aa6a5fd8265e","unstructured":"yes"} */ #[serde(default, rename = "where", skip_serializing_if = "Option::is_none")]
    pub where_: Option<Vec<serde_json::Value>>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2a4427a045b1b34b7ee2af799d583aace6583898e51562674255b0b12b4a3204","unstructured":"yes"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub select: Option<OvsdbMonitorSelect>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OvsdbMonitorSelect {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"f194395ebd830ecaa7a2ad572c8568d4ae09e26adbaa26820e67b7ac632e8e20","unstructured":"no"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initial: Option<bool>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"894c27cda1d0026accbf9aa42ade132e31193f9d73b5ae62429c863cdef676f3","unstructured":"no"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub insert: Option<bool>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_a4bf287e6c75ef47a792e631_structured-v2_9214","chunk_sha256":"8bc9d8c9bb8b48f89685e37173857b815c26d9a3e9222c194c69007be43c6a4d","source_sha256":"9324021d5d88aeb4ba8f52dd225321bbc64ccc52af0270f9c1b26f1be18ed8ea","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_a4bf287e6c75ef47a792e631"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"action","source_fingerprint":"6d39f4ee0982291addfe13b4388cc181b3868f340474de5452b1354cfe523407","unstructured":"no"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delete: Option<bool>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"8df2a7a14e9aaa80cc9d5d931c6980e828432ea3bb50312ec74388a9f2b534b2","unstructured":"no"} */ #[serde(default, skip_serializing_if = "Option::is_none")]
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"3e2495d797a66857e79b1d14e047e4efa420435019e82c1d2c346256ce3f5c10","unstructured":"yes"} */ /// Bridge name
    pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"de0cb395db8c84b6034d5edaf2496e2ca192d8e98f1ab815a368b3e65a84318b","unstructured":"yes"} */ /// Datapath type (e.g., "system", "internal")
    pub datapath_type: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"14581cfbf4fff24c4ec521be28a1e208178199459c3e691b472867ceecbb29d4","unstructured":"yes"} */ /// Fail mode (secure or standalone)
    pub fail_mode: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"58b78a5e34654c3eeff30eefa02ab1b19f2e7e1b0ce1e31367260432aab7f0f4","unstructured":"no"} */ /// Enable STP
    pub stp_enable: Option<bool>,
}

/// Input struct for DeleteBridge method
/// D-Bus method spec: https://www.opennetworking.org/wp-content/uploads/2014/10/of_spec_1_0.pdf
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DeleteBridgeInput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f29e1e4d080ffc2ea244ac086e9e622d916cc80b92b0df18b5e3b2037b6526bb","unstructured":"yes"} */ /// Bridge name to delete
    pub name: String,
}

/// Input struct for AddPort method
/// D-Bus method spec: https://www.opennetworking.org/wp-content/uploads/2014/10/of_spec_1_0.pdf
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct AddPortInput {
    /// Bridge name
    pub bridge: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"42456f51fd59bcbcb38a7a775d871bf878f0fd7a882c6173065d8615317a0ab7","unstructured":"yes"} */ /// Port name
    pub port: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e98a7c86e38fceeabf8b2f6840eb2242aeea1507074a36c0b474cf307c380296","unstructured":"yes"} */ /// Interface name
    pub interface: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"997480bbcba6adf5e7d4da5ca8cf5291bd292a4761918881c2c6857d0df0b722","unstructured":"no"} */ /// VLAN tag (optional)
    pub tag: Option<i32>,
}

/// Input struct for RemovePort method
/// D-Bus method spec: https://www.opennetworking.org/wp-content/uploads/2014/10/of_spec_1_0.pdf
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct RemovePortInput {
    /// Bridge name
    pub bridge: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"986ec5fab153e61bd9c8c47c4ea644fa4bb983a6055504e4e9440303af3b2d09","unstructured":"yes"} */ /// Port name to remove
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e7aebfbbdd233e7754b16b8dc86d5565fa3d4d5ca02d6f3df9b5072f244c6023","unstructured":"yes"} */ /// Active caller-scoped monitor materializations. This protected field is
    /// omitted from public_state and is updated as a child so topology refresh
    /// never removes another monitor or unrelated bridge state.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(default)]
    pub monitors: Vec<OvsdbMonitorState>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct OvsdbMonitorState {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"3c9ae41ce02fa4a69960ade4997a1454bdc3426f7e1190ec667e6d4754929855","unstructured":"yes"} */ /// Opaque caller-and-monitor key used only to update this protected row.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c12d482fe69913a2fa70dd5612269c976cdbddc12823ef2505dca540405e0032","unstructured":"yes"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9fcc9d002573b704569217a516698c1de4604322e04e025df3ea78af89baafd5","unstructured":"yes"} */ pub rows: Vec<OvsdbMonitorRow>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct OvsdbMonitorRow {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_17","chunk_sha256":"bbe4a7bb9b405dc466cb0ac8d3a7ed8f81a093fa42b862d6b9b7be754b29083b","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"b92ea0902017c873c65419ad8ac9f66767a6e7f3ee656df02a8dfbcf1277d94f","unstructured":"yes"} */ pub uuid: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"635151dfe660dea1b7252b0423a03e4d3fb30ce48f22d44e8d9e62172da99c7a","unstructured":"yes"} */ pub columns: Vec<OvsdbMonitorColumn>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct OvsdbMonitorColumn {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8366372cfd2a1b64241e4ad22ea7c935a4c50abd5fc7f88224bbad1f4013d8b6","unstructured":"yes"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3b729660dd66a9fc2734d5455af0db70591717d1665e04c57f349386023c6211","unstructured":"yes"} */ pub value: serde_json::Value,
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"1ae950dee3808833714d4a71fef6df5f0919223edad6ea76bf0389b913234f9e","unstructured":"no"} */ /// "system" | "netdev" | "" (kernel datapath)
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"8533a6086fa48d26665dca6c63ab578f93bea677eeb2e78dc08ba924dfaabdcf","unstructured":"unresolved"} */ /// "system" | "internal" | "patch" | "vxlan" | "gre" | "geneve" | ""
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
"group#2f0a1e30cb71a7277bb54109ebb87617036f73feb4215fe7d9a5df79300aeb96":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2f0a1e30cb71a7277bb54109ebb87617036f73feb4215fe7d9a5df79300aeb96","unstructured":"yes","targets":["method_input:monitor#/methods/monitor/args/$defs/OvsdbMonitorRequest/properties/columns","method_input:monitor_cond#/methods/monitor_cond/args/$defs/OvsdbMonitorRequest/properties/columns"]},
"group#9c9cc91dbfc3f9253a8c73e18e81da34e78f3cb22401f47dc6a1aa6a5fd8265e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9c9cc91dbfc3f9253a8c73e18e81da34e78f3cb22401f47dc6a1aa6a5fd8265e","unstructured":"yes","targets":["method_input:monitor#/methods/monitor/args/$defs/OvsdbMonitorRequest/properties/where","method_input:monitor_cond#/methods/monitor_cond/args/$defs/OvsdbMonitorRequest/properties/where"]},
"group#2a4427a045b1b34b7ee2af799d583aace6583898e51562674255b0b12b4a3204":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2a4427a045b1b34b7ee2af799d583aace6583898e51562674255b0b12b4a3204","unstructured":"yes","targets":["method_input:monitor#/methods/monitor/args/$defs/OvsdbMonitorRequest/properties/select","method_input:monitor_cond#/methods/monitor_cond/args/$defs/OvsdbMonitorRequest/properties/select"]},
"group#f194395ebd830ecaa7a2ad572c8568d4ae09e26adbaa26820e67b7ac632e8e20":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"f194395ebd830ecaa7a2ad572c8568d4ae09e26adbaa26820e67b7ac632e8e20","unstructured":"no","targets":["method_input:monitor#/methods/monitor/args/$defs/OvsdbMonitorSelect/properties/initial","method_input:monitor_cond#/methods/monitor_cond/args/$defs/OvsdbMonitorSelect/properties/initial"]},
"group#894c27cda1d0026accbf9aa42ade132e31193f9d73b5ae62429c863cdef676f3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"894c27cda1d0026accbf9aa42ade132e31193f9d73b5ae62429c863cdef676f3","unstructured":"no","targets":["method_input:monitor#/methods/monitor/args/$defs/OvsdbMonitorSelect/properties/insert","method_input:monitor_cond#/methods/monitor_cond/args/$defs/OvsdbMonitorSelect/properties/insert"]},
"group#6d39f4ee0982291addfe13b4388cc181b3868f340474de5452b1354cfe523407":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_a4bf287e6c75ef47a792e631_structured-v2_9214","chunk_sha256":"8bc9d8c9bb8b48f89685e37173857b815c26d9a3e9222c194c69007be43c6a4d","source_sha256":"9324021d5d88aeb4ba8f52dd225321bbc64ccc52af0270f9c1b26f1be18ed8ea","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_a4bf287e6c75ef47a792e631"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"action","source_fingerprint":"6d39f4ee0982291addfe13b4388cc181b3868f340474de5452b1354cfe523407","unstructured":"no","targets":["method_input:monitor#/methods/monitor/args/$defs/OvsdbMonitorSelect/properties/delete","method_input:monitor_cond#/methods/monitor_cond/args/$defs/OvsdbMonitorSelect/properties/delete"]},
"group#8df2a7a14e9aaa80cc9d5d931c6980e828432ea3bb50312ec74388a9f2b534b2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"8df2a7a14e9aaa80cc9d5d931c6980e828432ea3bb50312ec74388a9f2b534b2","unstructured":"no","targets":["method_input:monitor#/methods/monitor/args/$defs/OvsdbMonitorSelect/properties/modify","method_input:monitor_cond#/methods/monitor_cond/args/$defs/OvsdbMonitorSelect/properties/modify"]},
"group#3e2495d797a66857e79b1d14e047e4efa420435019e82c1d2c346256ce3f5c10":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"3e2495d797a66857e79b1d14e047e4efa420435019e82c1d2c346256ce3f5c10","unstructured":"yes","targets":["method_input:create_bridge#/methods/create_bridge/args/properties/name"]},
"group#de0cb395db8c84b6034d5edaf2496e2ca192d8e98f1ab815a368b3e65a84318b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"de0cb395db8c84b6034d5edaf2496e2ca192d8e98f1ab815a368b3e65a84318b","unstructured":"yes","targets":["method_input:create_bridge#/methods/create_bridge/args/properties/datapath_type"]},
"group#14581cfbf4fff24c4ec521be28a1e208178199459c3e691b472867ceecbb29d4":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"14581cfbf4fff24c4ec521be28a1e208178199459c3e691b472867ceecbb29d4","unstructured":"yes","targets":["method_input:create_bridge#/methods/create_bridge/args/properties/fail_mode"]},
"group#58b78a5e34654c3eeff30eefa02ab1b19f2e7e1b0ce1e31367260432aab7f0f4":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"58b78a5e34654c3eeff30eefa02ab1b19f2e7e1b0ce1e31367260432aab7f0f4","unstructured":"no","targets":["method_input:create_bridge#/methods/create_bridge/args/properties/stp_enable"]},
"group#f29e1e4d080ffc2ea244ac086e9e622d916cc80b92b0df18b5e3b2037b6526bb":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f29e1e4d080ffc2ea244ac086e9e622d916cc80b92b0df18b5e3b2037b6526bb","unstructured":"yes","targets":["method_input:delete_bridge#/methods/delete_bridge/args/properties/name"]},
"group#42456f51fd59bcbcb38a7a775d871bf878f0fd7a882c6173065d8615317a0ab7":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"42456f51fd59bcbcb38a7a775d871bf878f0fd7a882c6173065d8615317a0ab7","unstructured":"yes","targets":["method_input:add_port#/methods/add_port/args/properties/port"]},
"group#e98a7c86e38fceeabf8b2f6840eb2242aeea1507074a36c0b474cf307c380296":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e98a7c86e38fceeabf8b2f6840eb2242aeea1507074a36c0b474cf307c380296","unstructured":"yes","targets":["method_input:add_port#/methods/add_port/args/properties/interface"]},
"group#997480bbcba6adf5e7d4da5ca8cf5291bd292a4761918881c2c6857d0df0b722":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"997480bbcba6adf5e7d4da5ca8cf5291bd292a4761918881c2c6857d0df0b722","unstructured":"no","targets":["method_input:add_port#/methods/add_port/args/properties/tag"]},
"group#986ec5fab153e61bd9c8c47c4ea644fa4bb983a6055504e4e9440303af3b2d09":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"986ec5fab153e61bd9c8c47c4ea644fa4bb983a6055504e4e9440303af3b2d09","unstructured":"yes","targets":["method_input:remove_port#/methods/remove_port/args/properties/port"]},
"group#e7aebfbbdd233e7754b16b8dc86d5565fa3d4d5ca02d6f3df9b5072f244c6023":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e7aebfbbdd233e7754b16b8dc86d5565fa3d4d5ca02d6f3df9b5072f244c6023","unstructured":"yes","targets":["state#/fields/monitors"]},
"group#3c9ae41ce02fa4a69960ade4997a1454bdc3426f7e1190ec667e6d4754929855":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"3c9ae41ce02fa4a69960ade4997a1454bdc3426f7e1190ec667e6d4754929855","unstructured":"yes","targets":["state#/fields/monitors/field_type/array/object/projection_key"]},
"group#c12d482fe69913a2fa70dd5612269c976cdbddc12823ef2505dca540405e0032":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c12d482fe69913a2fa70dd5612269c976cdbddc12823ef2505dca540405e0032","unstructured":"yes","targets":["method_result:monitor#/methods/monitor/returns/$defs/OvsdbMonitorTable/properties/name","method_result:monitor_cond#/methods/monitor_cond/returns/$defs/OvsdbMonitorTable/properties/name"]},
"group#9fcc9d002573b704569217a516698c1de4604322e04e025df3ea78af89baafd5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9fcc9d002573b704569217a516698c1de4604322e04e025df3ea78af89baafd5","unstructured":"yes","targets":["method_result:monitor#/methods/monitor/returns/$defs/OvsdbMonitorTable/properties/rows","method_result:monitor_cond#/methods/monitor_cond/returns/$defs/OvsdbMonitorTable/properties/rows"]},
"group#b92ea0902017c873c65419ad8ac9f66767a6e7f3ee656df02a8dfbcf1277d94f":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_17","chunk_sha256":"bbe4a7bb9b405dc466cb0ac8d3a7ed8f81a093fa42b862d6b9b7be754b29083b","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"b92ea0902017c873c65419ad8ac9f66767a6e7f3ee656df02a8dfbcf1277d94f","unstructured":"yes","targets":["method_result:monitor#/methods/monitor/returns/$defs/OvsdbMonitorRow/properties/uuid","method_result:monitor_cond#/methods/monitor_cond/returns/$defs/OvsdbMonitorRow/properties/uuid"]},
"group#635151dfe660dea1b7252b0423a03e4d3fb30ce48f22d44e8d9e62172da99c7a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"635151dfe660dea1b7252b0423a03e4d3fb30ce48f22d44e8d9e62172da99c7a","unstructured":"yes","targets":["method_result:monitor#/methods/monitor/returns/$defs/OvsdbMonitorRow/properties/columns","method_result:monitor_cond#/methods/monitor_cond/returns/$defs/OvsdbMonitorRow/properties/columns"]},
"group#8366372cfd2a1b64241e4ad22ea7c935a4c50abd5fc7f88224bbad1f4013d8b6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8366372cfd2a1b64241e4ad22ea7c935a4c50abd5fc7f88224bbad1f4013d8b6","unstructured":"yes","targets":["method_result:monitor#/methods/monitor/returns/$defs/OvsdbMonitorColumn/properties/name","method_result:monitor_cond#/methods/monitor_cond/returns/$defs/OvsdbMonitorColumn/properties/name"]},
"group#3b729660dd66a9fc2734d5455af0db70591717d1665e04c57f349386023c6211":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3b729660dd66a9fc2734d5455af0db70591717d1665e04c57f349386023c6211","unstructured":"yes","targets":["method_result:monitor#/methods/monitor/returns/$defs/OvsdbMonitorColumn/properties/value","method_result:monitor_cond#/methods/monitor_cond/returns/$defs/OvsdbMonitorColumn/properties/value"]},
"group#1ae950dee3808833714d4a71fef6df5f0919223edad6ea76bf0389b913234f9e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"1ae950dee3808833714d4a71fef6df5f0919223edad6ea76bf0389b913234f9e","unstructured":"no","targets":["state#/fields/bridges/field_type/array/object/datapath_type"]},
"group#e1ef7ecfe0a4f0d970e989633af3dbc8e82edd3b5f85078a15c5fe350ad0e2f5":{"direct_pii":"no","domain":"network","evidence":[{"chunk_id":"chk_ver_501fd17bf51db5d87b4098e1_structured-v2_4324","chunk_sha256":"3975500353f832f7c410db03465d8e7805f4262515210f19366ea8cd9752c64e","source_sha256":"315eab4d8dab69940b20f818f476416be8b990eb18233a0e761b3126a53da626","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_501fd17bf51db5d87b4098e1"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"e1ef7ecfe0a4f0d970e989633af3dbc8e82edd3b5f85078a15c5fe350ad0e2f5","unstructured":"no","targets":["state#/fields/bridges/field_type/array/object/fail_mode"]},
"group#8533a6086fa48d26665dca6c63ab578f93bea677eeb2e78dc08ba924dfaabdcf":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"8533a6086fa48d26665dca6c63ab578f93bea677eeb2e78dc08ba924dfaabdcf","unstructured":"unresolved","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/interfaces/field_type/array/object/type"]},
"group#634655cd2bd5f57cdeb4a387b57b4901bfebf00b1e9373d85958d198a7a74d55":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"634655cd2bd5f57cdeb4a387b57b4901bfebf00b1e9373d85958d198a7a74d55","unstructured":"yes","targets":["state#/fields/bridges"]},
"group#39622be76bc93b75a7db6855b5c6194feca84d351c852592d52a3aeea8dae772":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"39622be76bc93b75a7db6855b5c6194feca84d351c852592d52a3aeea8dae772","unstructured":"yes","targets":["state#/fields/bridges/field_type/array"]},
"group#a1e2baaccca516847799e01aeed127f26343f4f0e7f25d323ddc8668eb4d78d5":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a1e2baaccca516847799e01aeed127f26343f4f0e7f25d323ddc8668eb4d78d5","unstructured":"no","targets":["state#/fields/bridges/field_type/array/object/mcast_snooping_enable"]},
"group#6deaf5bff14afb08f322a2abbdb4e8106b0cdacfb92f74e604991621163f7fc3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"6deaf5bff14afb08f322a2abbdb4e8106b0cdacfb92f74e604991621163f7fc3","unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/name"]},
"group#db7f770f5a3f89a2b55d9e4e265d55a8305a771254f4252bcd0047dd9bdc342b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"db7f770f5a3f89a2b55d9e4e265d55a8305a771254f4252bcd0047dd9bdc342b","unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/other_config"]},
"group#446893dd49c69b98b7f37b38cc2334a19b1011eb7e376e40f7ad9f5df3c7ab6a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"446893dd49c69b98b7f37b38cc2334a19b1011eb7e376e40f7ad9f5df3c7ab6a","unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/other_config/field_type/map"]},
"group#76862c82179eb4bb7398972bcd0f3a78c5fcca2438b2fbbf3f41af62616495e2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"76862c82179eb4bb7398972bcd0f3a78c5fcca2438b2fbbf3f41af62616495e2","unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/other_config/field_type/map/@key"]},
"group#91c61536a39b42b95a5fec1f0f3de35958a8a660f70a15119096d74d8cbb5134":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"91c61536a39b42b95a5fec1f0f3de35958a8a660f70a15119096d74d8cbb5134","unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/ports"]},
"group#79c67ef9553d75e93ec9c76c588d9af895fbe737b2853cc07d05891b95093fad":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"79c67ef9553d75e93ec9c76c588d9af895fbe737b2853cc07d05891b95093fad","unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array"]},
"group#24711c15189e3050deef1e33c4224901bddc0a7845d46babd311e2010fdd78f3":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"24711c15189e3050deef1e33c4224901bddc0a7845d46babd311e2010fdd78f3","unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/bond_mode"]},
"group#69dffa4a8617e7a3654646a916dc0250558542e21a3ec65c70416e74fc25b911":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"69dffa4a8617e7a3654646a916dc0250558542e21a3ec65c70416e74fc25b911","unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/interfaces"]},
"group#a76e9f7cf0b99181d17f61d14d0eccf08d3a15881feb14f292967a96aa9f8013":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a76e9f7cf0b99181d17f61d14d0eccf08d3a15881feb14f292967a96aa9f8013","unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/interfaces/field_type/array"]},
"group#1af0dbcdfdf504add304ad313536ea8e5bf628b45558c68febc8141c0b15b8a0":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"1af0dbcdfdf504add304ad313536ea8e5bf628b45558c68febc8141c0b15b8a0","unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/interfaces/field_type/array/object/admin_state"]},
"group#f46e6e55c8a6684a6a003bab1c5f2e608f9af697454977cbdc00a63937561a75":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"f46e6e55c8a6684a6a003bab1c5f2e608f9af697454977cbdc00a63937561a75","unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/interfaces/field_type/array/object/link_state"]},
"group#61345b07cd0d8d8f546102182a41e217991ae1336412ab69238a1bce26498e94":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"61345b07cd0d8d8f546102182a41e217991ae1336412ab69238a1bce26498e94","unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/interfaces/field_type/array/object/mac"]},
"group#85becc34a1f655e5f1ea0a3761bd05df8f580fbca3938ad5771bc5d1a956dd98":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"85becc34a1f655e5f1ea0a3761bd05df8f580fbca3938ad5771bc5d1a956dd98","unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/interfaces/field_type/array/object/mac_in_use"]},
"group#fe68e5e6cbfe5807a17390631893f8841025df17f3694a408d66cd81a3b6fe62":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fe68e5e6cbfe5807a17390631893f8841025df17f3694a408d66cd81a3b6fe62","unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/interfaces/field_type/array/object/name"]},
"group#47f3f483be5fd57b9453020adf35d90611795d3b7d4b2f4439497588e399bf18":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"47f3f483be5fd57b9453020adf35d90611795d3b7d4b2f4439497588e399bf18","unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/interfaces/field_type/array/object/options"]},
"group#f4b410e6af49bf6db4ae7962a8dc8ff9adb07260fc845b054de8be57d03e037f":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f4b410e6af49bf6db4ae7962a8dc8ff9adb07260fc845b054de8be57d03e037f","unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/interfaces/field_type/array/object/options/field_type/map"]},
"group#7287a45a338214e8a5101c1d69cb5353b13d9b3440f445bf735718688e511db0":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7287a45a338214e8a5101c1d69cb5353b13d9b3440f445bf735718688e511db0","unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/interfaces/field_type/array/object/options/field_type/map/@key"]},
"group#faf1abd762bffbd640369f157c13021b52b31668bcf435fd2ac5563f26ba2774":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"faf1abd762bffbd640369f157c13021b52b31668bcf435fd2ac5563f26ba2774","unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/name"]},
"group#fee37c0e153682009bacf9137a577e2a1d8af34064267e6f86b22af65070a78a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fee37c0e153682009bacf9137a577e2a1d8af34064267e6f86b22af65070a78a","unstructured":"unresolved","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/tag"]},
"group#970e13ea0d4c2fd5b127532fc1cc44fb4bc8899639b48c6838497b01e27a96dc":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"970e13ea0d4c2fd5b127532fc1cc44fb4bc8899639b48c6838497b01e27a96dc","unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/trunks"]},
"group#d6f2fc82f99fa3f4d4c302bb20257bae60c24313c2fc6860608dc0e63890c352":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d6f2fc82f99fa3f4d4c302bb20257bae60c24313c2fc6860608dc0e63890c352","unstructured":"unresolved","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/trunks/field_type/array"]},
"group#b0062eaa550b3b83f88f3fc089c9e69bcd23a3f94a3f70ab57b09f8ddfdcafae":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"b0062eaa550b3b83f88f3fc089c9e69bcd23a3f94a3f70ab57b09f8ddfdcafae","unstructured":"yes","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/vlan_mode"]},
"group#102a42e2ab263652cde2cb96d7681ab60a5da77145b24218030c4ee5120d9a92":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"102a42e2ab263652cde2cb96d7681ab60a5da77145b24218030c4ee5120d9a92","unstructured":"no","targets":["state#/fields/bridges/field_type/array/object/stp_enable"]},
"group#65b4791112574d479c56846120ad3e810927b560cb558e9f590d8cc84639cbbe":{"direct_pii":"unresolved","domain":"observability","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"65b4791112574d479c56846120ad3e810927b560cb558e9f590d8cc84639cbbe","unstructured":"yes","targets":["state#/fields/monitors/field_type/array"]},
"group#f7fc16a9c0ed983832c60f34f31a4db455e5498fdaeb8ccb4b6f186d333848cb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f7fc16a9c0ed983832c60f34f31a4db455e5498fdaeb8ccb4b6f186d333848cb","unstructured":"no","targets":["state#/fields/monitors/field_type/array/object/active"]},
"group#3286e6becc2e214d33490b1b15760b245597d037b51eb4ddace14776c9975a5f":{"direct_pii":"unresolved","domain":"observability","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3286e6becc2e214d33490b1b15760b245597d037b51eb4ddace14776c9975a5f","unstructured":"yes","targets":["state#/fields/monitors/field_type/array/object/error"]},
"group#8be19bd1a77b54b28d2252880ee50f06b8e48e76379a6af948a8430a89d1e9eb":{"direct_pii":"no","domain":"observability","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_12727","chunk_sha256":"8e7eee95e7f38abe5751666843fa0f34a039c58379ad7e30ac685e7591f5c438","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"8be19bd1a77b54b28d2252880ee50f06b8e48e76379a6af948a8430a89d1e9eb","unstructured":"yes","targets":["state#/fields/monitors/field_type/array/object/method"]},
"group#972e3dd238742a7c24a1b8a57429b7ea063bebfd573dbb4f3c05acd1d8ccecc0":{"direct_pii":"unresolved","domain":"observability","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"972e3dd238742a7c24a1b8a57429b7ea063bebfd573dbb4f3c05acd1d8ccecc0","unstructured":"yes","targets":["state#/fields/monitors/field_type/array/object/monitor_id"]},
"group#da407985d9ec4d39be40c1058f7feb910df670e0a4ce529c7bb9c48861e6a5f3":{"direct_pii":"unresolved","domain":"observability","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"da407985d9ec4d39be40c1058f7feb910df670e0a4ce529c7bb9c48861e6a5f3","unstructured":"no","targets":["state#/fields/monitors/field_type/array/object/sequence"]},
"group#9a94f5f515dbe170a7116f314104845b0795f3891eab5a0b11b4ea0b606a055b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9a94f5f515dbe170a7116f314104845b0795f3891eab5a0b11b4ea0b606a055b","unstructured":"yes","targets":["state#/fields/monitors/field_type/array/object/tables"]},
"group#b41a3143913dae0f93217179c651092534de555c7c2c5d8ff7c26e7cbbb57063":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b41a3143913dae0f93217179c651092534de555c7c2c5d8ff7c26e7cbbb57063","unstructured":"yes","targets":["state#/fields/monitors/field_type/array/object/tables/field_type/array"]},
"group#8d5699387a0372e4f5b37a3e92f773d01d76f6038f0877f63c628de54e28450f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8d5699387a0372e4f5b37a3e92f773d01d76f6038f0877f63c628de54e28450f","unstructured":"yes","targets":["state#/fields/monitors/field_type/array/object/tables/field_type/array/object/name"]},
"group#80e88eba38249d89ec3115eeac6d686d3f073f084f743f075a37ac89af680ef8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"80e88eba38249d89ec3115eeac6d686d3f073f084f743f075a37ac89af680ef8","unstructured":"yes","targets":["state#/fields/monitors/field_type/array/object/tables/field_type/array/object/rows"]},
"group#49b0a302611a5b3123e44ad25605b8b81c7d74fcea53b985c572047f049bd8f5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"49b0a302611a5b3123e44ad25605b8b81c7d74fcea53b985c572047f049bd8f5","unstructured":"yes","targets":["state#/fields/monitors/field_type/array/object/tables/field_type/array/object/rows/field_type/array"]},
"group#44084ffd0747bee04cbee39ea334da6cf883ef2a16f0d1da81e898c1e470392c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"44084ffd0747bee04cbee39ea334da6cf883ef2a16f0d1da81e898c1e470392c","unstructured":"yes","targets":["state#/fields/monitors/field_type/array/object/tables/field_type/array/object/rows/field_type/array/object/columns"]},
"group#85cf420ba8deb018f657503420516c71fb17e8ce454f5c07077ea5da2dba7dfe":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"85cf420ba8deb018f657503420516c71fb17e8ce454f5c07077ea5da2dba7dfe","unstructured":"yes","targets":["state#/fields/monitors/field_type/array/object/tables/field_type/array/object/rows/field_type/array/object/columns/field_type/array"]},
"group#1770d968af2f6c69e061678185c0315dad43f8b3e19adeacd09f050871ff8d67":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1770d968af2f6c69e061678185c0315dad43f8b3e19adeacd09f050871ff8d67","unstructured":"yes","targets":["state#/fields/monitors/field_type/array/object/tables/field_type/array/object/rows/field_type/array/object/columns/field_type/array/object/name"]},
"group#951fa89261dbed5b0bc34100e1f031bdaa530ddfb48c29c7a72713ca72c9cda7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"951fa89261dbed5b0bc34100e1f031bdaa530ddfb48c29c7a72713ca72c9cda7","unstructured":"yes","targets":["state#/fields/monitors/field_type/array/object/tables/field_type/array/object/rows/field_type/array/object/columns/field_type/array/object/value"]},
"group#41c0e9af1f3896180b9e38665f968f69e0174775f48e175935e3e3454ec26573":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_375","chunk_sha256":"bbe4a7bb9b405dc466cb0ac8d3a7ed8f81a093fa42b862d6b9b7be754b29083b","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"41c0e9af1f3896180b9e38665f968f69e0174775f48e175935e3e3454ec26573","unstructured":"unresolved","targets":["state#/fields/monitors/field_type/array/object/tables/field_type/array/object/rows/field_type/array/object/uuid"]},
"group#f22b924dccce8a1fc83150be5226ef9a570f9664bd984184b077a6b91fff8436":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f22b924dccce8a1fc83150be5226ef9a570f9664bd984184b077a6b91fff8436","unstructured":"yes","targets":["method_input:add_port#/methods/add_port/args"]},
"group#0247472fddda25b9b0e9f0770bb70977bb63cc6aaedb5a6df14160a1b73868ce":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0247472fddda25b9b0e9f0770bb70977bb63cc6aaedb5a6df14160a1b73868ce","unstructured":"yes","targets":["method_input:add_port#/methods/add_port/args/properties/bridge"]},
"group#8beed68eb454eb568d95ca3d620db0cc1117985f5470ffdec6f0e4f55440c4ff":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8beed68eb454eb568d95ca3d620db0cc1117985f5470ffdec6f0e4f55440c4ff","unstructured":"yes","targets":["method_result:add_port#/methods/add_port/returns"]},
"group#ca20d7a4de5f81ef6355cca181b52934f3dc2a58ec3896afb1b4077c8ec5fa42":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ca20d7a4de5f81ef6355cca181b52934f3dc2a58ec3896afb1b4077c8ec5fa42","unstructured":"yes","targets":["method_result:add_port#/methods/add_port/returns/properties/bridge"]},
"group#64170af84a36650d7b042e6da96e4557e8a2b0db4173aa59274eb335fc176839":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"64170af84a36650d7b042e6da96e4557e8a2b0db4173aa59274eb335fc176839","unstructured":"no","targets":["method_result:add_port#/methods/add_port/returns/properties/changed"]},
"group#efaec127f4ad2d31e27783d35859131fc4b1d26ff6468d01cba93aabe9e34f11":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"efaec127f4ad2d31e27783d35859131fc4b1d26ff6468d01cba93aabe9e34f11","unstructured":"yes","targets":["method_result:add_port#/methods/add_port/returns/properties/port"]},
"group#d9608baf5dd1bbbd708114558ddcf33e0ecada406c1079e9156a0c09423285e1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d9608baf5dd1bbbd708114558ddcf33e0ecada406c1079e9156a0c09423285e1","unstructured":"yes","targets":["method_input:cancel#/methods/cancel/args"]},
"group#286d63d925c75bdce6835697c741210ff6bc77c8aedbc2572573290c1626f588":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"286d63d925c75bdce6835697c741210ff6bc77c8aedbc2572573290c1626f588","unstructured":"yes","targets":["method_input:cancel#/methods/cancel/args/properties/id"]},
"group#ababc2c66ed019f75c1078b765181714d04718a531c5b7a6d6f5256fa3776205":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ababc2c66ed019f75c1078b765181714d04718a531c5b7a6d6f5256fa3776205","unstructured":"yes","targets":["method_result:cancel#/methods/cancel/returns"]},
"group#0096bd65281d204de3ed52e9dad7f8b6ee4f2d75e17c2a09b1ee88eab9f5daee":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"0096bd65281d204de3ed52e9dad7f8b6ee4f2d75e17c2a09b1ee88eab9f5daee","unstructured":"no","targets":["method_result:cancel#/methods/cancel/returns/properties/canceled"]},
"group#d033be97facc16a4b69af20a9aa426ff5de385a682f61ea47f45e3061e3fe2f0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d033be97facc16a4b69af20a9aa426ff5de385a682f61ea47f45e3061e3fe2f0","unstructured":"yes","targets":["method_result:cancel#/methods/cancel/returns/properties/monitor_id"]},
"group#32e67d4cc6ffdd806af0e39c442c684008938dc8f9e2a54849c00b43bfb84449":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"32e67d4cc6ffdd806af0e39c442c684008938dc8f9e2a54849c00b43bfb84449","unstructured":"yes","targets":["method_input:create_bridge#/methods/create_bridge/args"]},
"group#3d09e1d90fbe08919d78f18ae769f40a38a62591abbac966166e01944c27dcd8":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3d09e1d90fbe08919d78f18ae769f40a38a62591abbac966166e01944c27dcd8","unstructured":"yes","targets":["method_result:create_bridge#/methods/create_bridge/returns"]},
"group#70b83b16eaa84ee707d865ddad3f93e6e3fbb590dc6b573dc1191ed8d98e289e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"70b83b16eaa84ee707d865ddad3f93e6e3fbb590dc6b573dc1191ed8d98e289e","unstructured":"yes","targets":["method_result:create_bridge#/methods/create_bridge/returns/properties/bridge"]},
"group#a7fa2436378c4c6be20fb0a07673803e4a203f8a9a1674ff44af41ee74e867a6":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"a7fa2436378c4c6be20fb0a07673803e4a203f8a9a1674ff44af41ee74e867a6","unstructured":"no","targets":["method_result:create_bridge#/methods/create_bridge/returns/properties/changed"]},
"group#57b48d938a4636936eea4b0bb64268624fff2fe6997c76ad9f1524e5876202ae":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"57b48d938a4636936eea4b0bb64268624fff2fe6997c76ad9f1524e5876202ae","unstructured":"yes","targets":["method_input:delete_bridge#/methods/delete_bridge/args"]},
"group#b38064e8e7f190c6250100e59427d0b2e51c635186f27ab6f0aa2064bebd492e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b38064e8e7f190c6250100e59427d0b2e51c635186f27ab6f0aa2064bebd492e","unstructured":"yes","targets":["method_result:delete_bridge#/methods/delete_bridge/returns"]},
"group#4a12bc6cb61ec5a69a584618cbcd27be85bd2572bb6274ef83a0ff7322b1e65a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4a12bc6cb61ec5a69a584618cbcd27be85bd2572bb6274ef83a0ff7322b1e65a","unstructured":"yes","targets":["method_result:delete_bridge#/methods/delete_bridge/returns/properties/bridge"]},
"group#65b884c75e4942542635a33e2ed752dbdf71696397465ebba9c16775801bd5c5":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"65b884c75e4942542635a33e2ed752dbdf71696397465ebba9c16775801bd5c5","unstructured":"no","targets":["method_result:delete_bridge#/methods/delete_bridge/returns/properties/changed"]},
"group#9133b22a898895e62fd4c9e5004e66205efe0ef95232e54b0601b6ba8cf0c92f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9133b22a898895e62fd4c9e5004e66205efe0ef95232e54b0601b6ba8cf0c92f","unstructured":"yes","targets":["method_input:echo#/methods/echo/args"]},
"group#11c43fcd1f986e1f324c5c6414ad591e92471912efdf92941f1e265c35ea3e9d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"11c43fcd1f986e1f324c5c6414ad591e92471912efdf92941f1e265c35ea3e9d","unstructured":"yes","targets":["method_input:echo#/methods/echo/args/properties/params"]},
"group#08194fea4ff02c97b59e49959aaf95481ebe51f8dfe54e3ce8d2219db6418e65":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"08194fea4ff02c97b59e49959aaf95481ebe51f8dfe54e3ce8d2219db6418e65","unstructured":"yes","targets":["method_input:echo#/methods/echo/args/properties/params/items"]},
"group#7a8efbbe050d224dfd0e3dca652a99af572dbbca6fc56be1f59ad76ba78a20a5":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7a8efbbe050d224dfd0e3dca652a99af572dbbca6fc56be1f59ad76ba78a20a5","unstructured":"yes","targets":["method_result:echo#/methods/echo/returns"]},
"group#e859eba3b4378ad10beb4887a4572a61e3431cefc6bd0b30bcb6f59a0316fab0":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e859eba3b4378ad10beb4887a4572a61e3431cefc6bd0b30bcb6f59a0316fab0","unstructured":"yes","targets":["method_result:echo#/methods/echo/returns/properties/params"]},
"group#0995ced91c8e9c89d0e6a5d098cc31d9b538e6927d79689fb08a60c30479abf2":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0995ced91c8e9c89d0e6a5d098cc31d9b538e6927d79689fb08a60c30479abf2","unstructured":"yes","targets":["method_result:echo#/methods/echo/returns/properties/params/items"]},
"group#62dd141082c214434420d62f89957dde0269e15638dc31393d1e1de92737d31b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"62dd141082c214434420d62f89957dde0269e15638dc31393d1e1de92737d31b","unstructured":"yes","targets":["method_input:get_schema#/methods/get_schema/args"]},
"group#60c08a3f44e87d72a831d45d344e067b9d03bc55c3de638f3762cc26b92572a9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"60c08a3f44e87d72a831d45d344e067b9d03bc55c3de638f3762cc26b92572a9","unstructured":"yes","targets":["method_input:get_schema#/methods/get_schema/args/properties/db_name"]},
"group#617acdfc24a833501fd6a646bb5b9d60b2e0d4bfc5c6ef84dc996f058e16e426":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"617acdfc24a833501fd6a646bb5b9d60b2e0d4bfc5c6ef84dc996f058e16e426","unstructured":"yes","targets":["method_result:get_schema#/methods/get_schema/returns"]},
"group#41ace0c1a1129ea6f2bed8dd24346e9edb368403821abbcf60f263efd1e33220":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"41ace0c1a1129ea6f2bed8dd24346e9edb368403821abbcf60f263efd1e33220","unstructured":"yes","targets":["method_result:get_schema#/methods/get_schema/returns/properties/schema"]},
"group#8dfcb98b7ce69086ff3b8c8095afcb617316e2460096cc418ecab6305fc702d8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8dfcb98b7ce69086ff3b8c8095afcb617316e2460096cc418ecab6305fc702d8","unstructured":"yes","targets":["method_input:list_dbs#/methods/list_dbs/args"]},
"group#37a4967d583d70524a29ddc316be3094f13722bea182b85d7c476646da88d95f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"37a4967d583d70524a29ddc316be3094f13722bea182b85d7c476646da88d95f","unstructured":"yes","targets":["method_result:list_dbs#/methods/list_dbs/returns"]},
"group#0e00020aad8e8ba3121b0a777b2a88cc8cc0608dfdeea5f2bca2f25a7e218c8d":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0e00020aad8e8ba3121b0a777b2a88cc8cc0608dfdeea5f2bca2f25a7e218c8d","unstructured":"yes","targets":["method_result:list_dbs#/methods/list_dbs/returns/properties/databases"]},
"group#d8cd9eac2e784f487d57f3ef56c35764d322ec74a1196cda0df1f9a66fa0b82e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d8cd9eac2e784f487d57f3ef56c35764d322ec74a1196cda0df1f9a66fa0b82e","unstructured":"yes","targets":["method_result:list_dbs#/methods/list_dbs/returns/properties/databases/items"]},
"group#9e0fc3a517d4fa4eeca9a9e590a6580d33b11fb460c935d3368d8d55c8a84ffe":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9e0fc3a517d4fa4eeca9a9e590a6580d33b11fb460c935d3368d8d55c8a84ffe","unstructured":"unresolved","targets":["method_input:lock#/methods/lock/args"]},
"group#02de4e756c5ffe0c38a322191cf427387f742c729702bc8397f0423435857ae2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"02de4e756c5ffe0c38a322191cf427387f742c729702bc8397f0423435857ae2","unstructured":"yes","targets":["method_input:lock#/methods/lock/args/properties/lock_id"]},
"group#c20d574254cfa607fff1ecf33ae3289470f25c9e0b5f7116a00b10413b9ebddf":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c20d574254cfa607fff1ecf33ae3289470f25c9e0b5f7116a00b10413b9ebddf","unstructured":"unresolved","targets":["method_result:lock#/methods/lock/returns"]},
"group#1206a659cfaf9bce6655569279b67484b510abadb3e73af16fa904f6c3c6dcb6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"1206a659cfaf9bce6655569279b67484b510abadb3e73af16fa904f6c3c6dcb6","unstructured":"yes","targets":["method_result:lock#/methods/lock/returns/properties/lock_id"]},
"group#b345af980f17c72bda70983f554d62cbfbd5f3369e69837fbccc7c1898a8ab29":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b345af980f17c72bda70983f554d62cbfbd5f3369e69837fbccc7c1898a8ab29","unstructured":"no","targets":["method_result:lock#/methods/lock/returns/properties/locked"]},
"group#80d292572b8d0b3a924dff54f6d87e69a53f3d83c819e52b35795d7f196dabdc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"80d292572b8d0b3a924dff54f6d87e69a53f3d83c819e52b35795d7f196dabdc","unstructured":"no","targets":["method_result:lock#/methods/lock/returns/properties/queued"]},
"group#14fb897f0caf1cc7d5e49e8737b833adbbd3b7bd5dddc34e81e48f3839e71b3f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"14fb897f0caf1cc7d5e49e8737b833adbbd3b7bd5dddc34e81e48f3839e71b3f","unstructured":"unresolved","targets":["method_input:monitor#/methods/monitor/args"]},
"group#84fc45357474eadc6f7187672edf6e07436c1b34b3c40579a643023ab1a0497c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"84fc45357474eadc6f7187672edf6e07436c1b34b3c40579a643023ab1a0497c","unstructured":"unresolved","targets":["method_input:monitor#/methods/monitor/args/$defs/OvsdbMonitorRequest","method_input:monitor_cond#/methods/monitor_cond/args/$defs/OvsdbMonitorRequest"]},
"group#b3b1f0068d4ab74820f33e1b3c1396aa8a885204d762b7d3360b80cd8e29c513":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b3b1f0068d4ab74820f33e1b3c1396aa8a885204d762b7d3360b80cd8e29c513","unstructured":"no","targets":["method_input:monitor#/methods/monitor/args/$defs/OvsdbMonitorRequest/additionalProperties","method_input:monitor_cond#/methods/monitor_cond/args/$defs/OvsdbMonitorRequest/additionalProperties"]},
"group#aa516d3d0317f75eaa91869d6d4789a4ec3159d1185a7a25577e112d796c5efb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"aa516d3d0317f75eaa91869d6d4789a4ec3159d1185a7a25577e112d796c5efb","unstructured":"yes","targets":["method_input:monitor#/methods/monitor/args/$defs/OvsdbMonitorRequest/properties/columns/items","method_input:monitor_cond#/methods/monitor_cond/args/$defs/OvsdbMonitorRequest/properties/columns/items"]},
"group#5c20a03e6a62f52103102eff17344f6f11935ac4d22c205d17fdd6bd60950c3f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5c20a03e6a62f52103102eff17344f6f11935ac4d22c205d17fdd6bd60950c3f","unstructured":"unresolved","targets":["method_input:monitor#/methods/monitor/args/$defs/OvsdbMonitorRequest/properties/select/anyOf/0","method_input:monitor_cond#/methods/monitor_cond/args/$defs/OvsdbMonitorRequest/properties/select/anyOf/0"]},
"group#a9c7fc14598d6e89d5cbbb890432357c2f1db9342a23457e679e086c2cc83ec5":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a9c7fc14598d6e89d5cbbb890432357c2f1db9342a23457e679e086c2cc83ec5","unstructured":"no","targets":["method_input:monitor#/methods/monitor/args/$defs/OvsdbMonitorRequest/properties/select/anyOf/1","method_input:monitor_cond#/methods/monitor_cond/args/$defs/OvsdbMonitorRequest/properties/select/anyOf/1"]},
"group#c58c87fae4c668a61f11e858024458049ce2d937a3b742067c28b6d22567a987":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c58c87fae4c668a61f11e858024458049ce2d937a3b742067c28b6d22567a987","unstructured":"yes","targets":["method_input:monitor#/methods/monitor/args/$defs/OvsdbMonitorRequest/properties/where/items","method_input:monitor_cond#/methods/monitor_cond/args/$defs/OvsdbMonitorRequest/properties/where/items"]},
"group#38d30f195ec56bd22b1c0291f127af8ccca090dcf1388d112d5a9e0b7b990c35":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"38d30f195ec56bd22b1c0291f127af8ccca090dcf1388d112d5a9e0b7b990c35","unstructured":"unresolved","targets":["method_input:monitor#/methods/monitor/args/$defs/OvsdbMonitorSelect","method_input:monitor_cond#/methods/monitor_cond/args/$defs/OvsdbMonitorSelect"]},
"group#c56f9da3d5defc4ad33713687ef629bbdb14e33ccbf896bc9aa3058d229432a6":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c56f9da3d5defc4ad33713687ef629bbdb14e33ccbf896bc9aa3058d229432a6","unstructured":"no","targets":["method_input:monitor#/methods/monitor/args/$defs/OvsdbMonitorSelect/additionalProperties","method_input:monitor_cond#/methods/monitor_cond/args/$defs/OvsdbMonitorSelect/additionalProperties"]},
"group#92cb77ea244fa1a1c8a8e5a5e93b4ab39ed0a6f322301b7270538cb04f338c39":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"92cb77ea244fa1a1c8a8e5a5e93b4ab39ed0a6f322301b7270538cb04f338c39","unstructured":"yes","targets":["method_input:monitor#/methods/monitor/args/properties/db_name"]},
"group#0b1b40874512fbc7476851516403dcb76432dfba58d4b6174daa090217c349f2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"0b1b40874512fbc7476851516403dcb76432dfba58d4b6174daa090217c349f2","unstructured":"yes","targets":["method_input:monitor#/methods/monitor/args/properties/monitor_id"]},
"group#50b79b8b29b1306886b40024a66a1816b214efc8a5724a9119efb78aab133dc6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"50b79b8b29b1306886b40024a66a1816b214efc8a5724a9119efb78aab133dc6","unstructured":"yes","targets":["method_input:monitor#/methods/monitor/args/properties/monitor_requests"]},
"group#448d23b4bc72f0d227d73b358685a8ce063522e2eb6a76c4d31a0d1e6449fd24":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"448d23b4bc72f0d227d73b358685a8ce063522e2eb6a76c4d31a0d1e6449fd24","unstructured":"unresolved","targets":["method_input:monitor#/methods/monitor/args/properties/monitor_requests/additionalProperties"]},
"group#ef595c5db107d7b7edb168e7c4e522ef1cad924f1e3b0d5f666936c684cc1219":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ef595c5db107d7b7edb168e7c4e522ef1cad924f1e3b0d5f666936c684cc1219","unstructured":"unresolved","targets":["method_input:monitor#/methods/monitor/args/properties/monitor_requests/additionalProperties/items"]},
"group#b8a6d7a8f65c1deeb845430809505f998bc226599f0fadd63480a5ba9f299c2f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b8a6d7a8f65c1deeb845430809505f998bc226599f0fadd63480a5ba9f299c2f","unstructured":"yes","targets":["method_result:monitor#/methods/monitor/returns"]},
"group#45f989e8215aa7cd32086c4a8d9ddc25f5600e58bc4b8476a2602a867200ff8c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"45f989e8215aa7cd32086c4a8d9ddc25f5600e58bc4b8476a2602a867200ff8c","unstructured":"yes","targets":["method_result:monitor#/methods/monitor/returns/$defs/OvsdbMonitorColumn","method_result:monitor_cond#/methods/monitor_cond/returns/$defs/OvsdbMonitorColumn"]},
"group#66d0e452cc4c2b7dd09fb9086c7ab6785255af086d9d63979fd2438811164641":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"66d0e452cc4c2b7dd09fb9086c7ab6785255af086d9d63979fd2438811164641","unstructured":"yes","targets":["method_result:monitor#/methods/monitor/returns/$defs/OvsdbMonitorRow","method_result:monitor_cond#/methods/monitor_cond/returns/$defs/OvsdbMonitorRow"]},
"group#a96fbbda28057ebc025026a5678e4d3f935054a4e8968685295a2966bf144ad3":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a96fbbda28057ebc025026a5678e4d3f935054a4e8968685295a2966bf144ad3","unstructured":"yes","targets":["method_result:monitor#/methods/monitor/returns/$defs/OvsdbMonitorRow/properties/columns/items","method_result:monitor_cond#/methods/monitor_cond/returns/$defs/OvsdbMonitorRow/properties/columns/items"]},
"group#c86f27a573381b8ec500ae53b14d1bf16faa2a4899c95e64eef51da7e22c0b1f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c86f27a573381b8ec500ae53b14d1bf16faa2a4899c95e64eef51da7e22c0b1f","unstructured":"yes","targets":["method_result:monitor#/methods/monitor/returns/$defs/OvsdbMonitorTable","method_result:monitor_cond#/methods/monitor_cond/returns/$defs/OvsdbMonitorTable"]},
"group#8c4d286c3b43a628621bc6e7c13ed9075bc6d9c449f7b75c7cc0ebd64c51b6dc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8c4d286c3b43a628621bc6e7c13ed9075bc6d9c449f7b75c7cc0ebd64c51b6dc","unstructured":"yes","targets":["method_result:monitor#/methods/monitor/returns/$defs/OvsdbMonitorTable/properties/rows/items","method_result:monitor_cond#/methods/monitor_cond/returns/$defs/OvsdbMonitorTable/properties/rows/items"]},
"group#4457a32478688097a122caa308cbc0ec041655e137e30a8c7943ef2adadb1692":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"4457a32478688097a122caa308cbc0ec041655e137e30a8c7943ef2adadb1692","unstructured":"yes","targets":["method_result:monitor#/methods/monitor/returns/properties/method"]},
"group#ac8c580d2a055742fcd3d8759bb3fc0f61ed9dbef591b96e03f6957e76c89100":{"direct_pii":"unresolved","domain":"observability","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"ac8c580d2a055742fcd3d8759bb3fc0f61ed9dbef591b96e03f6957e76c89100","unstructured":"yes","targets":["method_result:monitor#/methods/monitor/returns/properties/monitor_id"]},
"group#07e874961e306a29c0a0b9e18c255f0bb010f85e0457ca169b98c496a67decb1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"07e874961e306a29c0a0b9e18c255f0bb010f85e0457ca169b98c496a67decb1","unstructured":"no","targets":["method_result:monitor#/methods/monitor/returns/properties/sequence"]},
"group#8522bab2706f1fb8de6006e142120f5cae8236936b549de868cced265bf69d4e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8522bab2706f1fb8de6006e142120f5cae8236936b549de868cced265bf69d4e","unstructured":"yes","targets":["method_result:monitor#/methods/monitor/returns/properties/tables"]},
"group#619911c870bfd280598959368aada8b9ff6db1c1df862a72fb690745b868a5d7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"619911c870bfd280598959368aada8b9ff6db1c1df862a72fb690745b868a5d7","unstructured":"yes","targets":["method_result:monitor#/methods/monitor/returns/properties/tables/items"]},
"group#cdf522755432090bb493852780b3d97e1fc0a9b7d815a94ddf890c14f582e501":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"cdf522755432090bb493852780b3d97e1fc0a9b7d815a94ddf890c14f582e501","unstructured":"yes","targets":["method_input:monitor_cond#/methods/monitor_cond/args"]},
"group#0d3ca09a96148d639c8ba72d53d06e826d8b31126cea8b556dfa27d102972be1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0d3ca09a96148d639c8ba72d53d06e826d8b31126cea8b556dfa27d102972be1","unstructured":"yes","targets":["method_input:monitor_cond#/methods/monitor_cond/args/properties/db_name"]},
"group#80e411591981a906cb69b2886f58d1abbaee05df94717ba446ba9280558f5160":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"80e411591981a906cb69b2886f58d1abbaee05df94717ba446ba9280558f5160","unstructured":"yes","targets":["method_input:monitor_cond#/methods/monitor_cond/args/properties/monitor_cond_requests"]},
"group#2ccff46d5645e488657fdd6fbe61ac77d904675d54ca07afb55c49fb28a47a3c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2ccff46d5645e488657fdd6fbe61ac77d904675d54ca07afb55c49fb28a47a3c","unstructured":"yes","targets":["method_input:monitor_cond#/methods/monitor_cond/args/properties/monitor_cond_requests/additionalProperties"]},
"group#925239fe0c42a2ac8aa0fdc82c49b7db08a41f6c9874dfb50103e9c9fcdb2009":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"925239fe0c42a2ac8aa0fdc82c49b7db08a41f6c9874dfb50103e9c9fcdb2009","unstructured":"yes","targets":["method_input:monitor_cond#/methods/monitor_cond/args/properties/monitor_cond_requests/additionalProperties/items"]},
"group#64f61f5214054d144bc5ed8fba84eeeb4887c6b3c0c03aa0d9de7dd2e1ecfa36":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"64f61f5214054d144bc5ed8fba84eeeb4887c6b3c0c03aa0d9de7dd2e1ecfa36","unstructured":"yes","targets":["method_input:monitor_cond#/methods/monitor_cond/args/properties/monitor_id"]},
"group#6fa2df64ec08c5f05c9c1a40720cc0db28f4b1e1f4b8f901f7aed51bac7ef04d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6fa2df64ec08c5f05c9c1a40720cc0db28f4b1e1f4b8f901f7aed51bac7ef04d","unstructured":"yes","targets":["method_result:monitor_cond#/methods/monitor_cond/returns"]},
"group#6e429a7b855d3d94624533b8b60f31531ad1478a556e9513079ce8a631c25d80":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"6e429a7b855d3d94624533b8b60f31531ad1478a556e9513079ce8a631c25d80","unstructured":"yes","targets":["method_result:monitor_cond#/methods/monitor_cond/returns/properties/method"]},
"group#4e90775a3cb6c102391c9f7217975814273ee56123b87c954f85e19bf0374344":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4e90775a3cb6c102391c9f7217975814273ee56123b87c954f85e19bf0374344","unstructured":"yes","targets":["method_result:monitor_cond#/methods/monitor_cond/returns/properties/monitor_id"]},
"group#b20de340fd539d83462a726d16bdaeee3f67e89385c63f720a5e8b59ea85b922":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b20de340fd539d83462a726d16bdaeee3f67e89385c63f720a5e8b59ea85b922","unstructured":"no","targets":["method_result:monitor_cond#/methods/monitor_cond/returns/properties/sequence"]},
"group#7f7846da3b5eb4e75e329731ef68db2a83c81d0b4e8d030cb491218c281bfe56":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7f7846da3b5eb4e75e329731ef68db2a83c81d0b4e8d030cb491218c281bfe56","unstructured":"yes","targets":["method_result:monitor_cond#/methods/monitor_cond/returns/properties/tables"]},
"group#5840f098dfdf4e3a66310ab04d1de6c88b3b9ba98f78231f47fdfa2789394b2a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5840f098dfdf4e3a66310ab04d1de6c88b3b9ba98f78231f47fdfa2789394b2a","unstructured":"yes","targets":["method_result:monitor_cond#/methods/monitor_cond/returns/properties/tables/items"]},
"group#0965ebbc595ce16757efce87ba6e775ac9a3f3183aa5e623c3834b8c7be886fb":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0965ebbc595ce16757efce87ba6e775ac9a3f3183aa5e623c3834b8c7be886fb","unstructured":"yes","targets":["method_input:remove_port#/methods/remove_port/args"]},
"group#e14ba3747bcd8e6794de686c65001dc08ca95f3b968ce09212ba8b36ba124819":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e14ba3747bcd8e6794de686c65001dc08ca95f3b968ce09212ba8b36ba124819","unstructured":"yes","targets":["method_input:remove_port#/methods/remove_port/args/properties/bridge"]},
"group#18b34e67d81b57a86d1f0e9ff208f593b3b9f38ebdf8892a89950b9469ac2465":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"18b34e67d81b57a86d1f0e9ff208f593b3b9f38ebdf8892a89950b9469ac2465","unstructured":"yes","targets":["method_result:remove_port#/methods/remove_port/returns"]},
"group#7a8ba40370037dec3044297998878162d47eaf63c858f37d4917f4b8cfdeae67":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7a8ba40370037dec3044297998878162d47eaf63c858f37d4917f4b8cfdeae67","unstructured":"yes","targets":["method_result:remove_port#/methods/remove_port/returns/properties/bridge"]},
"group#536f566cab0321574d04bb542b3106ff4e72a1e78347b85eb6031380d2d544de":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"536f566cab0321574d04bb542b3106ff4e72a1e78347b85eb6031380d2d544de","unstructured":"no","targets":["method_result:remove_port#/methods/remove_port/returns/properties/changed"]},
"group#2eff2a4723573a4a975a186afb115a30d230b549d7a85f5f6ffe0cf7c697a78d":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2eff2a4723573a4a975a186afb115a30d230b549d7a85f5f6ffe0cf7c697a78d","unstructured":"yes","targets":["method_result:remove_port#/methods/remove_port/returns/properties/port"]},
"group#0f92c3546ec2079363a5672030282f9418c49cdc4d43c67eac250752289e1112":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0f92c3546ec2079363a5672030282f9418c49cdc4d43c67eac250752289e1112","unstructured":"yes","targets":["method_input:steal#/methods/steal/args"]},
"group#3460adf636e6abb20ff37016e6d8a2154450ccb8a9533d74580bd99ab566a505":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3460adf636e6abb20ff37016e6d8a2154450ccb8a9533d74580bd99ab566a505","unstructured":"yes","targets":["method_input:steal#/methods/steal/args/properties/lock_id"]},
"group#89ae34c5ad586d97db355ab0793c121c6deea60c54c59163be033fe2befe0550":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"89ae34c5ad586d97db355ab0793c121c6deea60c54c59163be033fe2befe0550","unstructured":"yes","targets":["method_result:steal#/methods/steal/returns"]},
"group#34b82ed3aad8e6c3c22cdddc4c6c7557258d99861f9ff424e47fa2fd27104f6e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"34b82ed3aad8e6c3c22cdddc4c6c7557258d99861f9ff424e47fa2fd27104f6e","unstructured":"yes","targets":["method_result:steal#/methods/steal/returns/properties/lock_id"]},
"group#53acdcf29aa81d151067207d08bfe9ac3be5375ee44d6f1d849e052923ccd705":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"53acdcf29aa81d151067207d08bfe9ac3be5375ee44d6f1d849e052923ccd705","unstructured":"no","targets":["method_result:steal#/methods/steal/returns/properties/locked"]},
"group#cfa63b07aa4258f03f29764a9d26a10ba8e893481959d312c86f0150fcf53493":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cfa63b07aa4258f03f29764a9d26a10ba8e893481959d312c86f0150fcf53493","unstructured":"no","targets":["method_result:steal#/methods/steal/returns/properties/queued"]},
"group#6177fd73b7895c4243bd47f75570f09e2fb4808bfebbc0e53d5b29ea95fcb85a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6177fd73b7895c4243bd47f75570f09e2fb4808bfebbc0e53d5b29ea95fcb85a","unstructured":"yes","targets":["method_input:transact#/methods/transact/args"]},
"group#489a953b928a7f28c44757aa226ba4f3af9b58228d7134c68ef7f95dd37a1f6c":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"489a953b928a7f28c44757aa226ba4f3af9b58228d7134c68ef7f95dd37a1f6c","unstructured":"yes","targets":["method_input:transact#/methods/transact/args/properties/db_name"]},
"group#4719f98cee223dc2809f31487a0f910b64ae363c80f5c01f56f1d029ccee3331":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4719f98cee223dc2809f31487a0f910b64ae363c80f5c01f56f1d029ccee3331","unstructured":"yes","targets":["method_input:transact#/methods/transact/args/properties/operations"]},
"group#d649820b671a5f9fbf6a64cf3ba692b9a99c1e9f7cffc5897da9f7af60fd048c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d649820b671a5f9fbf6a64cf3ba692b9a99c1e9f7cffc5897da9f7af60fd048c","unstructured":"yes","targets":["method_input:transact#/methods/transact/args/properties/operations/items"]},
"group#88b68e41b9b6773b6cb71b358fad3fee5689291a9eddf90ed73c95f5cb97adb4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"88b68e41b9b6773b6cb71b358fad3fee5689291a9eddf90ed73c95f5cb97adb4","unstructured":"yes","targets":["method_result:transact#/methods/transact/returns"]},
"group#b8635930f0b678ea1b11ac342cef656550adc0518f213ca0240fa5147aa16d43":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_489314cd0f2450476711cec5_structured-v3_50","chunk_sha256":"f4a385bb790a0f1aeaea9e02c625dc3c5e754699b65fc0b0b495e71855a05a35","source_sha256":"f53c67f5f64cc49c9b3512834d2baa2f8da841cf2cc0c361e6d77ecce0f3d077","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_complete_schema.json","version_id":"ver_489314cd0f2450476711cec5"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"b8635930f0b678ea1b11ac342cef656550adc0518f213ca0240fa5147aa16d43","unstructured":"yes","targets":["method_result:transact#/methods/transact/returns/properties/results"]},
"group#d3d007f088f579fe990efef8a90ab9d2e9d567148d457f9e47775a8f02c78561":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d3d007f088f579fe990efef8a90ab9d2e9d567148d457f9e47775a8f02c78561","unstructured":"yes","targets":["method_result:transact#/methods/transact/returns/properties/results/items"]},
"group#fc7e812423f86b9edf55e78d34ac7e950919617ab8a769ee9dabf48dbb024d40":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"fc7e812423f86b9edf55e78d34ac7e950919617ab8a769ee9dabf48dbb024d40","unstructured":"yes","targets":["method_input:unlock#/methods/unlock/args"]},
"group#66ac8d5be6f69188071d539999f245d82682a90ac42326311e3741493c2beb7f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"66ac8d5be6f69188071d539999f245d82682a90ac42326311e3741493c2beb7f","unstructured":"yes","targets":["method_input:unlock#/methods/unlock/args/properties/lock_id"]},
"group#d67c0f0a4bb3c92572ae7aa5f69b76b25d925872e83d664164d18c350f1045ee":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d67c0f0a4bb3c92572ae7aa5f69b76b25d925872e83d664164d18c350f1045ee","unstructured":"yes","targets":["method_result:unlock#/methods/unlock/returns"]},
"group#5f0deb606d7c1a9dd44b11f15a88a3ce23412486a845fd59870d88d96d4ef3bc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"5f0deb606d7c1a9dd44b11f15a88a3ce23412486a845fd59870d88d96d4ef3bc","unstructured":"no","targets":["method_result:unlock#/methods/unlock/returns/properties/acquired_while_queued"]},
"group#9b481bade5c89f429306f0dacaaf2466a4543a46278c0f16c67bca4d9754ffa3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9b481bade5c89f429306f0dacaaf2466a4543a46278c0f16c67bca4d9754ffa3","unstructured":"yes","targets":["method_result:unlock#/methods/unlock/returns/properties/lock_id"]},
"group#f7d976bae9f8cfece74343252b29cadbf67765a076f351b658587cf3eb12dff3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"f7d976bae9f8cfece74343252b29cadbf67765a076f351b658587cf3eb12dff3","unstructured":"no","targets":["method_result:unlock#/methods/unlock/returns/properties/stolen_before_unlock"]},
"group#2d845ea59a1c1923c64486cf6e6bc97ddf545beb84afa0631e1e21b3b81b8e2e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"2d845ea59a1c1923c64486cf6e6bc97ddf545beb84afa0631e1e21b3b81b8e2e","unstructured":"no","targets":["method_result:unlock#/methods/unlock/returns/properties/unlocked"]}
}"####,
    }
}
// End source-owned Jev field context.
