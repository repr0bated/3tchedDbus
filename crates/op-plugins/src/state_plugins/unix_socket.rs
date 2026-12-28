//! The bridge-owned shared tonic listener. Registration metadata belongs to
//! shared_unix_socket; this plugin never creates an independent listener.

use anyhow::{Result, bail};
use async_trait::async_trait;
use op_state::{ApplyResult, Checkpoint, PluginCapabilities, StateDiff, StatePlugin};
use op_state_store::{CapabilityDecl, PluginSchema, SideEffect};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use simd_json::OwnedValue;

pub const SHARED_CONTAINER_SOCKET: &str = "/run/ghostbridge/container.sock";
fn default_protocol() -> String {
    "grpc".into()
}
fn default_backlog() -> u32 {
    128
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BindInput {
    /// Must equal the bridge's configured shared container socket path.
    pub path: String,
    #[serde(default = "default_protocol")]
    pub protocol: String,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListenInput {
    pub path: String,
    /// Requested kernel backlog, 1..=65535; the kernel may cap it.
    #[serde(default = "default_backlog")]
    pub backlog: u32,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AcceptInput {
    pub path: String,
    /// Observe tonic's next accepted transport connection after this cursor.
    /// Omission starts after the current tail; no socket/FD is transferred.
    #[serde(default)]
    pub after_sequence: Option<u64>,
    /// Supply a previous observation's generation to detect bridge restart.
    #[serde(default)]
    pub generation: Option<String>,
    /// Bounded wait, 0..=60 seconds. Omission is a nonblocking observation.
    #[serde(default)]
    pub timeout_secs: Option<u64>,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CloseInput {
    pub path: String,
    /// Shut down actual active connections as well as the listener. A caller
    /// using this socket can lose its own response; D-Bus/TCP remain available.
    #[serde(default)]
    pub force: bool,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[schemars(extend("x-oscal-subid" = "sch.software.plugin.unix-socket.schema@v1"))]
#[schemars(extend("x-oscal-category" = "service"))]
pub struct UnixSocketState {
    #[schemars(extend("readOnly" = true))]
    pub path: String,
    #[schemars(extend("readOnly" = true))]
    pub protocol: String,
    /// closed, bound, or listening; reported by the actual listener owner.
    #[schemars(extend("readOnly" = true))]
    pub phase: String,
    #[schemars(extend("readOnly" = true))]
    pub generation: String,
    #[schemars(extend("readOnly" = true))]
    pub binding_generation: u64,
    #[schemars(extend("readOnly" = true))]
    pub requested_backlog: Option<u32>,
    #[schemars(extend("readOnly" = true))]
    pub active_connections: u64,
    #[schemars(extend("readOnly" = true))]
    pub accepted_connections: u64,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct AcceptedConnection {
    pub sequence: u64,
    /// Observation identifier only; never a usable descriptor or session ID.
    pub connection_id: String,
    pub binding_generation: u64,
    pub accepted_at_unix_ms: u64,
    /// Kernel peer credentials, not proof of authenticated SID1/OIA1 identity.
    pub peer_uid: Option<u32>,
    pub peer_gid: Option<u32>,
    pub peer_pid: Option<i32>,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct AcceptOutput {
    pub event: Option<AcceptedConnection>,
    pub observed_generation: String,
    pub cursor: u64,
    /// True only when a positive requested wait expires without an event.
    pub timed_out: bool,
}

pub fn unix_socket_schema_derived() -> PluginSchema {
    use super::plugin_scaffold_helpers::method_decl_from_schemars_with_output as method;
    let root = serde_json::to_value(schemars::schema_for!(UnixSocketState)).expect("socket schema");
    let mut schema = super::schemars_adapter::plugin_schema_from_json(
        "unix_socket",
        "2.0.0",
        "Lifecycle and connection observations for the bridge-owned shared tonic listener",
        &root,
    );
    for (name, decl) in [
        (
            "bind",
            method::<BindInput, UnixSocketState>(
                "bind",
                SideEffect::Mutation,
                false,
                "network.write",
                "mut.service.unix-socket.bind@v1",
            ),
        ),
        (
            "listen",
            method::<ListenInput, UnixSocketState>(
                "listen",
                SideEffect::Mutation,
                false,
                "network.write",
                "mut.service.unix-socket.listen@v1",
            ),
        ),
        (
            "accept",
            method::<AcceptInput, AcceptOutput>(
                "accept",
                SideEffect::Read,
                true,
                "network.read",
                "obs.service.unix-socket.accept@v1",
            ),
        ),
        (
            "close",
            method::<CloseInput, UnixSocketState>(
                "close",
                SideEffect::Mutation,
                false,
                "network.write",
                "mut.service.unix-socket.close@v1",
            ),
        ),
    ] {
        schema.methods.insert(name.into(), decl);
    }
    for (id, description) in [
        ("network.write", "Grants: bind, listen, close."),
        (
            "network.read",
            "Grants: observe accepted transport connections.",
        ),
    ] {
        schema.capabilities.insert(
            id.into(),
            CapabilityDecl {
                id: id.into(),
                description: description.into(),
            },
        );
    }
    super::common::oscal::ensure_category_metadata_fields(&mut schema);
    schema
}

#[derive(Default)]
pub struct UnixSocketPlugin;
impl UnixSocketPlugin {
    pub fn new() -> Self {
        Self
    }
}
#[async_trait]
impl StatePlugin for UnixSocketPlugin {
    fn name(&self) -> &str {
        "unix_socket"
    }
    fn version(&self) -> &str {
        "2.0.0"
    }
    fn schema(&self) -> Option<PluginSchema> {
        Some(unix_socket_schema_derived().subsidiary(|_| false))
    }
    async fn calculate_diff(&self, _: &OwnedValue, _: &OwnedValue) -> Result<StateDiff> {
        bail!("listener lifecycle is controlled by the bridge-owned plugin methods")
    }
    async fn apply_state(&self, _: &StateDiff) -> Result<ApplyResult> {
        bail!("listener state cannot be applied outside its bridge owner")
    }
    async fn verify_state(&self, _: &OwnedValue) -> Result<bool> {
        bail!("listener verification requires the bridge-owned controller")
    }
    async fn create_checkpoint(&self) -> Result<Checkpoint> {
        bail!("live transport connections cannot be checkpointed")
    }
    async fn rollback(&self, _: &Checkpoint) -> Result<()> {
        bail!("live transport connections cannot be rolled back")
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
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn schema_is_typed_and_keeps_only_listener_inputs() {
        let schema = unix_socket_schema_derived();
        assert_eq!(schema.version, "2.0.0");
        assert_eq!(schema.methods.len(), 4);
        assert!(
            schema
                .methods
                .values()
                .all(|method| method.returns.is_some())
        );
        assert!(
            serde_json::from_value::<BindInput>(
                serde_json::json!({"path":"/tmp/x","name":"ignored"})
            )
            .is_err()
        );
        assert!(
            serde_json::from_value::<AcceptInput>(serde_json::json!({"path":"/tmp/x"})).is_ok()
        );
    }
}
inventory::submit! {
    crate::default_registry::PluginReg::new("unix_socket", |_ctx| std::sync::Arc::new(UnixSocketPlugin::new()))
}

// Source-owned Jev field context. Candidate classifications require review.
inventory::submit! {
    op_blob::field_context::PluginFieldContexts {
        plugin_id: "unix_socket",
        contract_sha256: "5b15dcafacf995295a041cbdf388e4c1f854a0c170e143671330b11de8395bb7",
        annotations_json: r####"{"version":2,"runs":[{"model":"jev-1.16.0","questions_sha256":"ccbfe5b0f3852cf895b03e49d8f616019e7b471535a6ecde2ba77def254c27a3","date":"2026-12-28"}],"categories":["identifiers_references","networking_infrastructure_systems","temporal_date_time","enumerations_sets_choice","quantities","observability_audit_governance","coding_vcs_software_architecture"],"types":["cursor","version","duration","file_path","enum","count","timestamp","record_ref","actor_ref"],"restricted_reasons":[],"labels":[
{"run":0,"secret":["no",160,"contents"],"personal":["no",90,"contents"],"restricted":"no","targets":["method_input:accept#/methods/accept/args"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_input:accept#/methods/accept/args/additionalProperties"]},
{"run":0,"category":0,"type":[0,900],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:accept#/methods/accept/args/properties/after_sequence"]},
{"run":0,"category":0,"type":[1,750],"secret":["no",20,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:accept#/methods/accept/args/properties/generation"]},
{"run":0,"category":1,"secret":["no",50,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:accept#/methods/accept/args/properties/path"]},
{"run":0,"category":2,"type":[2,970],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:accept#/methods/accept/args/properties/timeout_secs"]},
{"run":0,"secret":["no",90,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_input:bind#/methods/bind/args"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_input:bind#/methods/bind/args/additionalProperties"]},
{"run":0,"category":1,"type":[3,900],"secret":["no",60,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:bind#/methods/bind/args/properties/path"]},
{"run":0,"category":3,"type":[4,770],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:bind#/methods/bind/args/properties/protocol"]},
{"run":0,"secret":["no",60,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_input:close#/methods/close/args"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_input:close#/methods/close/args/additionalProperties"]},
{"run":0,"category":3,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:close#/methods/close/args/properties/force"]},
{"run":0,"category":1,"type":[3,850],"secret":["no",40,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:close#/methods/close/args/properties/path"]},
{"run":0,"secret":["no",110,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_input:listen#/methods/listen/args"]},
{"run":0,"secret":["no",40,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_input:listen#/methods/listen/args/additionalProperties"]},
{"run":0,"category":4,"type":[5,750],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:listen#/methods/listen/args/properties/backlog"]},
{"run":0,"category":1,"type":[3,950],"secret":["no",30,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:listen#/methods/listen/args/properties/path"]},
{"run":0,"secret":["unresolved",180,"contents"],"personal":["unresolved",90,"contents"],"restricted":"unresolved","targets":["method_result:accept#/methods/accept/returns"]},
{"run":0,"secret":["unresolved",220,"contents"],"personal":["unresolved",30,"contents"],"restricted":"unresolved","targets":["method_result:accept#/methods/accept/returns/$defs/AcceptedConnection"]},
{"run":0,"category":2,"type":[6,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:accept#/methods/accept/returns/$defs/AcceptedConnection/properties/accepted_at_unix_ms"]},
{"run":0,"category":0,"type":[1,970],"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:accept#/methods/accept/returns/$defs/AcceptedConnection/properties/binding_generation"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:accept#/methods/accept/returns/$defs/AcceptedConnection/properties/connection_id"]},
{"run":0,"category":0,"secret":["no",20,"model"],"personal":["no",160,"model"],"restricted":"no","targets":["method_result:accept#/methods/accept/returns/$defs/AcceptedConnection/properties/peer_gid"]},
{"run":0,"category":0,"type":[7,710],"secret":["no",20,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_result:accept#/methods/accept/returns/$defs/AcceptedConnection/properties/peer_pid"]},
{"run":0,"category":5,"type":[8,830],"secret":["no",20,"panel"],"personal":["unresolved",490,"panel"],"restricted":"unresolved","targets":["method_result:accept#/methods/accept/returns/$defs/AcceptedConnection/properties/peer_uid"]},
{"run":0,"category":0,"type":[1,910],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:accept#/methods/accept/returns/$defs/AcceptedConnection/properties/sequence"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:accept#/methods/accept/returns/properties/cursor"]},
{"run":0,"secret":["unresolved",80,"contents"],"personal":["unresolved",50,"contents"],"restricted":"unresolved","targets":["method_result:accept#/methods/accept/returns/properties/event"]},
{"run":0,"secret":["unresolved",90,"contents"],"personal":["unresolved",100,"contents"],"restricted":"unresolved","targets":["method_result:accept#/methods/accept/returns/properties/event/anyOf/0"]},
{"run":0,"category":6,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:accept#/methods/accept/returns/properties/event/anyOf/1"]},
{"run":0,"category":0,"type":[1,970],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:accept#/methods/accept/returns/properties/observed_generation"]},
{"run":0,"category":3,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:accept#/methods/accept/returns/properties/timed_out"]},
{"run":0,"secret":["no",140,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:bind#/methods/bind/returns"]},
{"run":0,"category":4,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:bind#/methods/bind/returns/properties/accepted_connections"]},
{"run":0,"category":4,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:bind#/methods/bind/returns/properties/active_connections"]},
{"run":0,"category":0,"type":[1,970],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:bind#/methods/bind/returns/properties/binding_generation"]},
{"run":0,"category":0,"type":[1,900],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:bind#/methods/bind/returns/properties/generation"]},
{"run":0,"category":1,"type":[3,820],"secret":["no",60,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:bind#/methods/bind/returns/properties/path"]},
{"run":0,"category":3,"type":[4,760],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:bind#/methods/bind/returns/properties/phase","method_result:close#/methods/close/returns/properties/phase","method_result:listen#/methods/listen/returns/properties/phase","state#/fields/phase"]},
{"run":0,"category":3,"type":[4,810],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:bind#/methods/bind/returns/properties/protocol"]},
{"run":0,"category":4,"type":[5,830],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:bind#/methods/bind/returns/properties/requested_backlog"]},
{"run":0,"secret":["no",50,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:close#/methods/close/returns"]},
{"run":0,"category":4,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:close#/methods/close/returns/properties/accepted_connections"]},
{"run":0,"category":4,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:close#/methods/close/returns/properties/active_connections"]},
{"run":0,"category":0,"type":[1,970],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:close#/methods/close/returns/properties/binding_generation"]},
{"run":0,"category":0,"type":[1,920],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:close#/methods/close/returns/properties/generation"]},
{"run":0,"category":1,"type":[3,760],"secret":["no",30,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:close#/methods/close/returns/properties/path"]},
{"run":0,"category":3,"type":[4,830],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:close#/methods/close/returns/properties/protocol"]},
{"run":0,"category":4,"type":[5,990],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:close#/methods/close/returns/properties/requested_backlog"]},
{"run":0,"secret":["no",170,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_result:listen#/methods/listen/returns"]},
{"run":0,"category":4,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:listen#/methods/listen/returns/properties/accepted_connections"]},
{"run":0,"category":4,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:listen#/methods/listen/returns/properties/active_connections"]},
{"run":0,"category":0,"type":[1,960],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:listen#/methods/listen/returns/properties/binding_generation"]},
{"run":0,"category":0,"type":[1,910],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:listen#/methods/listen/returns/properties/generation"]},
{"run":0,"category":1,"type":[3,860],"secret":["no",30,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:listen#/methods/listen/returns/properties/path"]},
{"run":0,"category":3,"type":[4,830],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:listen#/methods/listen/returns/properties/protocol"]},
{"run":0,"category":4,"type":[5,730],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:listen#/methods/listen/returns/properties/requested_backlog"]},
{"run":0,"category":4,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/accepted_connections"]},
{"run":0,"category":4,"type":[5,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/active_connections"]},
{"run":0,"category":0,"type":[1,980],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/binding_generation"]},
{"run":0,"category":0,"type":[1,980],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/generation"]},
{"run":0,"category":1,"type":[3,760],"secret":["no",40,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["state#/fields/path"]},
{"run":0,"category":3,"type":[4,700],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/protocol"]},
{"run":0,"category":4,"type":[5,990],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["state#/fields/requested_backlog"]}
]}"####,
    }
}
// End source-owned Jev field context.
