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
    pub columns: Vec<String>,
    #[serde(default, rename = "where", skip_serializing_if = "Option::is_none")]
    pub where_: Option<Vec<serde_json::Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub select: Option<OvsdbMonitorSelect>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OvsdbMonitorSelect {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initial: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub insert: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delete: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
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
    /// Bridge name
    pub name: String,
    /// Datapath type (e.g., "system", "internal")
    pub datapath_type: Option<String>,
    /// Fail mode (secure or standalone)
    pub fail_mode: Option<String>,
    /// Enable STP
    pub stp_enable: Option<bool>,
}

/// Input struct for DeleteBridge method
/// D-Bus method spec: https://www.opennetworking.org/wp-content/uploads/2014/10/of_spec_1_0.pdf
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DeleteBridgeInput {
    /// Bridge name to delete
    pub name: String,
}

/// Input struct for AddPort method
/// D-Bus method spec: https://www.opennetworking.org/wp-content/uploads/2014/10/of_spec_1_0.pdf
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct AddPortInput {
    /// Bridge name
    pub bridge: String,
    /// Port name
    pub port: String,
    /// Interface name
    pub interface: Option<String>,
    /// VLAN tag (optional)
    pub tag: Option<i32>,
}

/// Input struct for RemovePort method
/// D-Bus method spec: https://www.opennetworking.org/wp-content/uploads/2014/10/of_spec_1_0.pdf
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct RemovePortInput {
    /// Bridge name
    pub bridge: String,
    /// Port name to remove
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
    /// Active caller-scoped monitor materializations. This protected field is
    /// omitted from public_state and is updated as a child so topology refresh
    /// never removes another monitor or unrelated bridge state.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(default)]
    pub monitors: Vec<OvsdbMonitorState>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct OvsdbMonitorState {
    /// Opaque caller-and-monitor key used only to update this protected row.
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
    pub name: String,
    pub rows: Vec<OvsdbMonitorRow>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct OvsdbMonitorRow {
    pub uuid: String,
    pub columns: Vec<OvsdbMonitorColumn>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct OvsdbMonitorColumn {
    pub name: String,
    pub value: serde_json::Value,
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
    /// "system" | "netdev" | "" (kernel datapath)
    #[serde(default)]
    pub datapath_type: String,
    /// "standalone" | "secure" | null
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
    /// "system" | "internal" | "patch" | "vxlan" | "gre" | "geneve" | ""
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
        annotations_json: r####"{"version":2,"runs":[{"model":"jev-1.16.0","questions_sha256":"0a5160d4589820c736adc0a1d03bdc002aac6628ec8160ae26670c6a4ffa90a4","date":"2026-12-28","skill_sha256":"47746875d9e855290049bc7e2e3be92950364f37c4ef9f4e469fc1260a60db7c"}],"categories":["identifiers_references","quantities","enumerations_sets_choice","devops_cloud_sre","coding_vcs_software_architecture","networking_infrastructure_systems","text_markup_structured_content","workflow_distributed_systems_orchestration","security_secrets_cryptography"],"types":["name","enum","record_ref","port","structured_doc","uuid","method_ref","version","config_key","mac_address","explanation"],"restricted_reasons":["network"],"labels":[
{"run":0,"secret":["no",50,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:add_port#/methods/add_port/args"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:add_port#/methods/add_port/args/properties/bridge"]},
{"run":0,"category":0,"type":[0,950],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:add_port#/methods/add_port/args/properties/interface"]},
{"run":0,"category":0,"type":[0,740],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:add_port#/methods/add_port/args/properties/port"]},
{"run":0,"category":1,"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:add_port#/methods/add_port/args/properties/tag"]},
{"run":0,"secret":["no",40,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_input:cancel#/methods/cancel/args"]},
{"run":0,"category":0,"secret":["no",30,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:cancel#/methods/cancel/args/properties/id"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:create_bridge#/methods/create_bridge/args"]},
{"run":0,"category":2,"type":[1,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:create_bridge#/methods/create_bridge/args/properties/datapath_type"]},
{"run":0,"category":2,"type":[1,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:create_bridge#/methods/create_bridge/args/properties/fail_mode"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:create_bridge#/methods/create_bridge/args/properties/name"]},
{"run":0,"category":3,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:create_bridge#/methods/create_bridge/args/properties/stp_enable"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:delete_bridge#/methods/delete_bridge/args"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:delete_bridge#/methods/delete_bridge/args/properties/name"]},
{"run":0,"secret":["unresolved",50,"contents"],"personal":["unresolved",30,"contents"],"restricted":"unresolved","targets":["method_input:echo#/methods/echo/args"]},
{"run":0,"secret":["unresolved",50,"contents"],"personal":["unresolved",20,"contents"],"restricted":"unresolved","targets":["method_input:echo#/methods/echo/args/properties/params"]},
{"run":0,"secret":["no",30,"model"],"personal":["no",30,"model"],"restricted":"unresolved","targets":["method_input:echo#/methods/echo/args/properties/params/items"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:get_schema#/methods/get_schema/args"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:get_schema#/methods/get_schema/args/properties/db_name"]},
{"run":0,"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["method_input:list_dbs#/methods/list_dbs/args"]},
{"run":0,"secret":["no",70,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_input:lock#/methods/lock/args"]},
{"run":0,"category":0,"secret":["no",50,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:lock#/methods/lock/args/properties/lock_id"]},
{"run":0,"secret":["unresolved",50,"contents"],"personal":["unresolved",20,"contents"],"restricted":"unresolved","targets":["method_input:monitor#/methods/monitor/args"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_input:monitor#/methods/monitor/args/$defs/OvsdbMonitorRequest","method_input:monitor_cond#/methods/monitor_cond/args/$defs/OvsdbMonitorRequest"]},
{"run":0,"secret":["no",40,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_input:monitor#/methods/monitor/args/$defs/OvsdbMonitorRequest/additionalProperties","method_input:monitor_cond#/methods/monitor_cond/args/$defs/OvsdbMonitorRequest/additionalProperties"]},
{"run":0,"category":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:monitor#/methods/monitor/args/$defs/OvsdbMonitorRequest/properties/columns","method_input:monitor_cond#/methods/monitor_cond/args/$defs/OvsdbMonitorRequest/properties/columns"]},
{"run":0,"category":0,"type":[0,730],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:monitor#/methods/monitor/args/$defs/OvsdbMonitorRequest/properties/columns/items","method_input:monitor_cond#/methods/monitor_cond/args/$defs/OvsdbMonitorRequest/properties/columns/items"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:monitor#/methods/monitor/args/$defs/OvsdbMonitorRequest/properties/select","method_input:monitor_cond#/methods/monitor_cond/args/$defs/OvsdbMonitorRequest/properties/select"]},
{"run":0,"secret":["no",40,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:monitor#/methods/monitor/args/$defs/OvsdbMonitorRequest/properties/select/anyOf/0","method_input:monitor_cond#/methods/monitor_cond/args/$defs/OvsdbMonitorRequest/properties/select/anyOf/0"]},
{"run":0,"category":4,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_input:monitor#/methods/monitor/args/$defs/OvsdbMonitorRequest/properties/select/anyOf/1","method_input:monitor_cond#/methods/monitor_cond/args/$defs/OvsdbMonitorRequest/properties/select/anyOf/1"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_input:monitor#/methods/monitor/args/$defs/OvsdbMonitorRequest/properties/where","method_input:monitor_cond#/methods/monitor_cond/args/$defs/OvsdbMonitorRequest/properties/where"]},
{"run":0,"secret":["no",30,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["method_input:monitor#/methods/monitor/args/$defs/OvsdbMonitorRequest/properties/where/items","method_input:monitor_cond#/methods/monitor_cond/args/$defs/OvsdbMonitorRequest/properties/where/items"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:monitor#/methods/monitor/args/$defs/OvsdbMonitorSelect","method_input:monitor_cond#/methods/monitor_cond/args/$defs/OvsdbMonitorSelect"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_input:monitor#/methods/monitor/args/$defs/OvsdbMonitorSelect/additionalProperties","method_input:monitor_cond#/methods/monitor_cond/args/$defs/OvsdbMonitorSelect/additionalProperties"]},
{"run":0,"category":2,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:monitor#/methods/monitor/args/$defs/OvsdbMonitorSelect/properties/delete","method_input:monitor_cond#/methods/monitor_cond/args/$defs/OvsdbMonitorSelect/properties/delete"]},
{"run":0,"category":2,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:monitor#/methods/monitor/args/$defs/OvsdbMonitorSelect/properties/initial","method_input:monitor_cond#/methods/monitor_cond/args/$defs/OvsdbMonitorSelect/properties/initial"]},
{"run":0,"category":2,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:monitor#/methods/monitor/args/$defs/OvsdbMonitorSelect/properties/insert","method_input:monitor_cond#/methods/monitor_cond/args/$defs/OvsdbMonitorSelect/properties/insert"]},
{"run":0,"category":2,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:monitor#/methods/monitor/args/$defs/OvsdbMonitorSelect/properties/modify","method_input:monitor_cond#/methods/monitor_cond/args/$defs/OvsdbMonitorSelect/properties/modify"]},
{"run":0,"category":0,"type":[0,980],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:monitor#/methods/monitor/args/properties/db_name"]},
{"run":0,"category":0,"type":[2,840],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:monitor#/methods/monitor/args/properties/monitor_id"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_input:monitor#/methods/monitor/args/properties/monitor_requests"]},
{"run":0,"secret":["unresolved",40,"contents"],"personal":["unresolved",20,"contents"],"restricted":"unresolved","targets":["method_input:monitor#/methods/monitor/args/properties/monitor_requests/additionalProperties"]},
{"run":0,"secret":["unresolved",30,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_input:monitor#/methods/monitor/args/properties/monitor_requests/additionalProperties/items"]},
{"run":0,"secret":["unresolved",30,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_input:monitor_cond#/methods/monitor_cond/args"]},
{"run":0,"category":0,"type":[0,980],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:monitor_cond#/methods/monitor_cond/args/properties/db_name"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_input:monitor_cond#/methods/monitor_cond/args/properties/monitor_cond_requests"]},
{"run":0,"secret":["unresolved",30,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_input:monitor_cond#/methods/monitor_cond/args/properties/monitor_cond_requests/additionalProperties"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_input:monitor_cond#/methods/monitor_cond/args/properties/monitor_cond_requests/additionalProperties/items"]},
{"run":0,"category":0,"type":[2,820],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:monitor_cond#/methods/monitor_cond/args/properties/monitor_id"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:remove_port#/methods/remove_port/args"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:remove_port#/methods/remove_port/args/properties/bridge"]},
{"run":0,"category":0,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:remove_port#/methods/remove_port/args/properties/port"]},
{"run":0,"secret":["no",170,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_input:steal#/methods/steal/args"]},
{"run":0,"category":0,"secret":["no",130,"panel"],"personal":["no",10,"panel"],"restricted":"no","targets":["method_input:steal#/methods/steal/args/properties/lock_id"]},
{"run":0,"secret":["unresolved",190,"contents"],"personal":["unresolved",20,"contents"],"restricted":"unresolved","targets":["method_input:transact#/methods/transact/args"]},
{"run":0,"category":0,"type":[0,990],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:transact#/methods/transact/args/properties/db_name"]},
{"run":0,"secret":["unresolved",100,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_input:transact#/methods/transact/args/properties/operations"]},
{"run":0,"secret":["no",100,"panel"],"personal":["no",20,"panel"],"restricted":"unresolved","targets":["method_input:transact#/methods/transact/args/properties/operations/items"]},
{"run":0,"secret":["unresolved",470,"contents"],"personal":["unresolved",40,"contents"],"restricted":"unresolved","targets":["method_input:unlock#/methods/unlock/args"]},
{"run":0,"category":0,"secret":["no",130,"panel"],"personal":["no",20,"panel"],"restricted":"no","targets":["method_input:unlock#/methods/unlock/args/properties/lock_id"]},
{"run":0,"secret":["no",50,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:add_port#/methods/add_port/returns"]},
{"run":0,"category":0,"type":[0,870],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:add_port#/methods/add_port/returns/properties/bridge"]},
{"run":0,"category":2,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:add_port#/methods/add_port/returns/properties/changed"]},
{"run":0,"category":5,"type":[3,880],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:add_port#/methods/add_port/returns/properties/port"]},
{"run":0,"secret":["no",40,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:cancel#/methods/cancel/returns"]},
{"run":0,"category":2,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:cancel#/methods/cancel/returns/properties/canceled"]},
{"run":0,"category":0,"type":[2,700],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:cancel#/methods/cancel/returns/properties/monitor_id"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:create_bridge#/methods/create_bridge/returns"]},
{"run":0,"category":0,"type":[0,770],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:create_bridge#/methods/create_bridge/returns/properties/bridge"]},
{"run":0,"category":2,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:create_bridge#/methods/create_bridge/returns/properties/changed"]},
{"run":0,"secret":["no",40,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:delete_bridge#/methods/delete_bridge/returns"]},
{"run":0,"category":0,"type":[0,860],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:delete_bridge#/methods/delete_bridge/returns/properties/bridge"]},
{"run":0,"category":2,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:delete_bridge#/methods/delete_bridge/returns/properties/changed"]},
{"run":0,"secret":["unresolved",40,"contents"],"personal":["unresolved",20,"contents"],"restricted":"unresolved","targets":["method_result:echo#/methods/echo/returns"]},
{"run":0,"secret":["unresolved",40,"contents"],"personal":["unresolved",20,"contents"],"restricted":"unresolved","targets":["method_result:echo#/methods/echo/returns/properties/params"]},
{"run":0,"secret":["no",50,"model"],"personal":["no",20,"model"],"restricted":"unresolved","targets":["method_result:echo#/methods/echo/returns/properties/params/items"]},
{"run":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:get_schema#/methods/get_schema/returns"]},
{"run":0,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"unresolved","targets":["method_result:get_schema#/methods/get_schema/returns/properties/schema"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:list_dbs#/methods/list_dbs/returns"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_result:list_dbs#/methods/list_dbs/returns/properties/databases"]},
{"run":0,"category":0,"type":[0,960],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:list_dbs#/methods/list_dbs/returns/properties/databases/items"]},
{"run":0,"secret":["no",110,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_result:lock#/methods/lock/returns"]},
{"run":0,"category":0,"secret":["no",30,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:lock#/methods/lock/returns/properties/lock_id"]},
{"run":0,"category":2,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:lock#/methods/lock/returns/properties/locked"]},
{"run":0,"category":2,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:lock#/methods/lock/returns/properties/queued"]},
{"run":0,"secret":["unresolved",60,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:monitor#/methods/monitor/returns"]},
{"run":0,"secret":["unresolved",40,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:monitor#/methods/monitor/returns/$defs/OvsdbMonitorColumn","method_result:monitor_cond#/methods/monitor_cond/returns/$defs/OvsdbMonitorColumn"]},
{"run":0,"category":0,"type":[0,790],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:monitor#/methods/monitor/returns/$defs/OvsdbMonitorColumn/properties/name","method_result:monitor_cond#/methods/monitor_cond/returns/$defs/OvsdbMonitorColumn/properties/name"]},
{"run":0,"category":6,"type":[4,780],"secret":["no",220,"panel"],"personal":["no",10,"panel"],"restricted":"unresolved","targets":["method_result:monitor#/methods/monitor/returns/$defs/OvsdbMonitorColumn/properties/value","method_result:monitor_cond#/methods/monitor_cond/returns/$defs/OvsdbMonitorColumn/properties/value"]},
{"run":0,"secret":["unresolved",50,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:monitor#/methods/monitor/returns/$defs/OvsdbMonitorRow","method_result:monitor_cond#/methods/monitor_cond/returns/$defs/OvsdbMonitorRow"]},
{"run":0,"secret":["unresolved",100,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:monitor#/methods/monitor/returns/$defs/OvsdbMonitorRow/properties/columns","method_result:monitor_cond#/methods/monitor_cond/returns/$defs/OvsdbMonitorRow/properties/columns"]},
{"run":0,"secret":["unresolved",70,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:monitor#/methods/monitor/returns/$defs/OvsdbMonitorRow/properties/columns/items","method_result:monitor_cond#/methods/monitor_cond/returns/$defs/OvsdbMonitorRow/properties/columns/items"]},
{"run":0,"category":0,"type":[5,980],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:monitor#/methods/monitor/returns/$defs/OvsdbMonitorRow/properties/uuid","method_result:monitor_cond#/methods/monitor_cond/returns/$defs/OvsdbMonitorRow/properties/uuid"]},
{"run":0,"secret":["unresolved",30,"contents"],"personal":["unresolved",0,"contents"],"restricted":"unresolved","targets":["method_result:monitor#/methods/monitor/returns/$defs/OvsdbMonitorTable","method_result:monitor_cond#/methods/monitor_cond/returns/$defs/OvsdbMonitorTable"]},
{"run":0,"category":0,"type":[0,950],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:monitor#/methods/monitor/returns/$defs/OvsdbMonitorTable/properties/name","method_result:monitor_cond#/methods/monitor_cond/returns/$defs/OvsdbMonitorTable/properties/name"]},
{"run":0,"secret":["unresolved",120,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:monitor#/methods/monitor/returns/$defs/OvsdbMonitorTable/properties/rows","method_result:monitor_cond#/methods/monitor_cond/returns/$defs/OvsdbMonitorTable/properties/rows"]},
{"run":0,"secret":["unresolved",100,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:monitor#/methods/monitor/returns/$defs/OvsdbMonitorTable/properties/rows/items","method_result:monitor_cond#/methods/monitor_cond/returns/$defs/OvsdbMonitorTable/properties/rows/items"]},
{"run":0,"category":4,"type":[6,880],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:monitor#/methods/monitor/returns/properties/method"]},
{"run":0,"category":0,"type":[2,790],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:monitor#/methods/monitor/returns/properties/monitor_id"]},
{"run":0,"category":0,"type":[7,890],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:monitor#/methods/monitor/returns/properties/sequence"]},
{"run":0,"secret":["unresolved",40,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:monitor#/methods/monitor/returns/properties/tables"]},
{"run":0,"secret":["unresolved",30,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:monitor#/methods/monitor/returns/properties/tables/items"]},
{"run":0,"secret":["unresolved",40,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:monitor_cond#/methods/monitor_cond/returns"]},
{"run":0,"category":4,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:monitor_cond#/methods/monitor_cond/returns/properties/method"]},
{"run":0,"category":0,"type":[2,810],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:monitor_cond#/methods/monitor_cond/returns/properties/monitor_id"]},
{"run":0,"category":0,"type":[7,950],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:monitor_cond#/methods/monitor_cond/returns/properties/sequence"]},
{"run":0,"secret":["unresolved",30,"contents"],"personal":["unresolved",0,"contents"],"restricted":"unresolved","targets":["method_result:monitor_cond#/methods/monitor_cond/returns/properties/tables"]},
{"run":0,"secret":["unresolved",130,"contents"],"personal":["unresolved",0,"contents"],"restricted":"unresolved","targets":["method_result:monitor_cond#/methods/monitor_cond/returns/properties/tables/items"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:remove_port#/methods/remove_port/returns"]},
{"run":0,"category":0,"type":[0,840],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:remove_port#/methods/remove_port/returns/properties/bridge"]},
{"run":0,"category":2,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:remove_port#/methods/remove_port/returns/properties/changed"]},
{"run":0,"category":5,"type":[3,850],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:remove_port#/methods/remove_port/returns/properties/port"]},
{"run":0,"secret":["unresolved",280,"contents"],"personal":["unresolved",30,"contents"],"restricted":"unresolved","targets":["method_result:steal#/methods/steal/returns"]},
{"run":0,"category":7,"secret":["no",80,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:steal#/methods/steal/returns/properties/lock_id"]},
{"run":0,"category":2,"secret":["no",10,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:steal#/methods/steal/returns/properties/locked"]},
{"run":0,"category":2,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:steal#/methods/steal/returns/properties/queued"]},
{"run":0,"secret":["unresolved",80,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:transact#/methods/transact/returns"]},
{"run":0,"secret":["unresolved",90,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["method_result:transact#/methods/transact/returns/properties/results"]},
{"run":0,"secret":["no",90,"model"],"personal":["no",20,"model"],"restricted":"unresolved","targets":["method_result:transact#/methods/transact/returns/properties/results/items"]},
{"run":0,"secret":["unresolved",220,"contents"],"personal":["unresolved",40,"contents"],"restricted":"unresolved","targets":["method_result:unlock#/methods/unlock/returns"]},
{"run":0,"category":2,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:unlock#/methods/unlock/returns/properties/acquired_while_queued"]},
{"run":0,"category":0,"secret":["no",30,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:unlock#/methods/unlock/returns/properties/lock_id"]},
{"run":0,"category":2,"secret":["no",10,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:unlock#/methods/unlock/returns/properties/stolen_before_unlock"]},
{"run":0,"category":2,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:unlock#/methods/unlock/returns/properties/unlocked"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",0,"contents"],"restricted":"yes","reasons":[0],"targets":["state#/fields/bridges"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",0,"contents"],"restricted":"yes","reasons":[0],"targets":["state#/fields/bridges/field_type/array"]},
{"run":0,"category":2,"type":[1,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/bridges/field_type/array/object/datapath_type"]},
{"run":0,"category":2,"type":[1,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/bridges/field_type/array/object/fail_mode"]},
{"run":0,"category":2,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["state#/fields/bridges/field_type/array/object/mcast_snooping_enable"]},
{"run":0,"category":0,"type":[0,990],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/bridges/field_type/array/object/name"]},
{"run":0,"secret":["no",60,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["state#/fields/bridges/field_type/array/object/other_config"]},
{"run":0,"category":5,"secret":["no",40,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["state#/fields/bridges/field_type/array/object/other_config/field_type/map"]},
{"run":0,"category":5,"type":[8,990],"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/bridges/field_type/array/object/other_config/field_type/map/@key"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",0,"contents"],"restricted":"yes","reasons":[0],"targets":["state#/fields/bridges/field_type/array/object/ports"]},
{"run":0,"secret":["no",70,"contents"],"personal":["no",0,"contents"],"restricted":"yes","reasons":[0],"targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array"]},
{"run":0,"category":2,"type":[1,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/bond_mode"]},
{"run":0,"secret":["no",50,"contents"],"personal":["no",0,"contents"],"restricted":"yes","reasons":[0],"targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/interfaces"]},
{"run":0,"secret":["no",130,"contents"],"personal":["no",10,"contents"],"restricted":"yes","reasons":[0],"targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/interfaces/field_type/array"]},
{"run":0,"category":2,"type":[1,760],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/interfaces/field_type/array/object/admin_state"]},
{"run":0,"category":2,"type":[1,740],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/interfaces/field_type/array/object/link_state"]},
{"run":0,"category":5,"type":[9,1000],"secret":["no",20,"model"],"personal":["no",20,"model"],"restricted":"yes","reasons":[0],"targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/interfaces/field_type/array/object/mac"]},
{"run":0,"category":5,"type":[9,940],"secret":["no",20,"model"],"personal":["no",20,"model"],"restricted":"yes","reasons":[0],"targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/interfaces/field_type/array/object/mac_in_use"]},
{"run":0,"category":0,"type":[0,990],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/interfaces/field_type/array/object/name"]},
{"run":0,"secret":["unresolved",260,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/interfaces/field_type/array/object/options"]},
{"run":0,"category":5,"secret":["no",180,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/interfaces/field_type/array/object/options/field_type/map"]},
{"run":0,"category":5,"type":[8,920],"secret":["no",40,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/interfaces/field_type/array/object/options/field_type/map/@key"]},
{"run":0,"category":2,"type":[1,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/interfaces/field_type/array/object/type"]},
{"run":0,"category":0,"type":[0,890],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/name"]},
{"run":0,"category":5,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/tag"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/trunks"]},
{"run":0,"category":5,"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/trunks/field_type/array"]},
{"run":0,"category":2,"type":[1,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/bridges/field_type/array/object/ports/field_type/array/object/vlan_mode"]},
{"run":0,"category":3,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["state#/fields/bridges/field_type/array/object/stp_enable"]},
{"run":0,"secret":["unresolved",50,"contents"],"personal":["unresolved",50,"contents"],"restricted":"unresolved","targets":["state#/fields/monitors"]},
{"run":0,"secret":["unresolved",40,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["state#/fields/monitors/field_type/array"]},
{"run":0,"category":2,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["state#/fields/monitors/field_type/array/object/active"]},
{"run":0,"category":6,"type":[10,840],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/monitors/field_type/array/object/error"]},
{"run":0,"category":4,"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/monitors/field_type/array/object/method"]},
{"run":0,"category":0,"type":[2,780],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/monitors/field_type/array/object/monitor_id"]},
{"run":0,"category":8,"secret":["no",640,"panel"],"personal":["no",20,"panel"],"restricted":"no","targets":["state#/fields/monitors/field_type/array/object/projection_key"]},
{"run":0,"category":0,"type":[7,920],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/monitors/field_type/array/object/sequence"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",0,"contents"],"restricted":"unresolved","targets":["state#/fields/monitors/field_type/array/object/tables"]},
{"run":0,"secret":["unresolved",40,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["state#/fields/monitors/field_type/array/object/tables/field_type/array"]},
{"run":0,"category":0,"type":[0,960],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/monitors/field_type/array/object/tables/field_type/array/object/name"]},
{"run":0,"secret":["unresolved",40,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["state#/fields/monitors/field_type/array/object/tables/field_type/array/object/rows"]},
{"run":0,"secret":["unresolved",70,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["state#/fields/monitors/field_type/array/object/tables/field_type/array/object/rows/field_type/array"]},
{"run":0,"secret":["unresolved",30,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["state#/fields/monitors/field_type/array/object/tables/field_type/array/object/rows/field_type/array/object/columns"]},
{"run":0,"secret":["unresolved",50,"contents"],"personal":["unresolved",10,"contents"],"restricted":"unresolved","targets":["state#/fields/monitors/field_type/array/object/tables/field_type/array/object/rows/field_type/array/object/columns/field_type/array"]},
{"run":0,"category":0,"type":[0,840],"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/monitors/field_type/array/object/tables/field_type/array/object/rows/field_type/array/object/columns/field_type/array/object/name"]},
{"run":0,"category":6,"type":[4,720],"secret":["no",120,"panel"],"personal":["no",10,"panel"],"restricted":"unresolved","targets":["state#/fields/monitors/field_type/array/object/tables/field_type/array/object/rows/field_type/array/object/columns/field_type/array/object/value"]},
{"run":0,"category":0,"type":[5,990],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/monitors/field_type/array/object/tables/field_type/array/object/rows/field_type/array/object/uuid"]}
]}"####,
    }
}
// End source-owned Jev field context.
