//! The door tunnel: the host door (10.0.0.2:8090) spliced over a shared socket
//! into the door-owning container's own tonic door, where TLS ends.
//!
//! The host bridge owns the mux (crate `op-tunnel-mux`). This plugin is its
//! sealed schema: state and controls are methods visible through 3tchedFS on
//! the host and in the chatbot. The bytes never pass through this plugin or
//! state; they stay on the socket.

use anyhow::Result;
use async_trait::async_trait;
use op_state::{ApplyResult, Checkpoint, DiffMetadata, PluginCapabilities, StateDiff, StatePlugin};
use op_state_store::{CapabilityDecl, PluginSchema, SideEffect};
use serde::{Deserialize, Serialize};
use simd_json::OwnedValue as Value;

/// Observed door state, committed by the bridge after each method.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(extend("x-oscal-subid" = "sch.software.plugin.tunnel.schema@v1"))]
#[schemars(extend("x-oscal-category" = "network"))]
pub struct TunnelState {
    /// Host door address the mux listens on.
    pub door: String,
    /// Shared door socket bound into the door-owning container.
    pub socket: String,
    /// Whether new door connections are delivered.
    pub open: bool,
    /// Host uids of containers holding the door (one is the owner).
    pub waiting_uids: Vec<u32>,
    /// Accepts held open by the owner.
    pub waiting: u32,
    /// Door connections currently spliced.
    pub active: u32,
    /// Unix seconds of the oldest active connection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oldest_active_since: Option<i64>,
    /// Browser listener host, absent when the browser door is not configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(extend("x-oscal-subid" = "sch.software.plugin.tunnel.browser-door@v1"))]
    pub browser_door: Option<String>,
    /// Whether the browser door delivers new connections.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "sch.software.plugin.tunnel.browser-open@v1"))]
    pub browser_open: bool,
    /// Total pending browser accepts across all containers.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "sch.software.plugin.tunnel.browser-waiting@v1"))]
    pub browser_waiting: u32,
    /// Total active browser splices across all containers.
    #[serde(default)]
    #[schemars(extend("x-oscal-subid" = "sch.software.plugin.tunnel.browser-active@v1"))]
    pub browser_active: u32,
}

#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum Door {
    #[default]
    Control,
    Browser,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SetOpenInput {
    /// true delivers new door connections; false refuses them and drops every
    /// active connection.
    pub open: bool,
    #[serde(default)]
    pub door: Door,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CloseConnectionsInput {
    #[serde(default)]
    pub door: Door,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CloseConnectionsOutput {
    /// Active connections dropped.
    pub closed: u32,
    pub state: TunnelState,
}

pub struct TunnelPlugin;

impl Default for TunnelPlugin {
    fn default() -> Self {
        Self
    }
}

#[async_trait]
impl StatePlugin for TunnelPlugin {
    fn name(&self) -> &str {
        "tunnel"
    }
    fn version(&self) -> &str {
        "1.1.0"
    }
    fn schema(&self) -> Option<PluginSchema> {
        let mut schema = tunnel_schema();
        super::common::oscal::ensure_category_metadata_fields(&mut schema);
        Some(schema.subsidiary(|capability| matches!(capability, "tunnel.read")))
    }
    async fn calculate_diff(&self, _current: &Value, _desired: &Value) -> Result<StateDiff> {
        Ok(StateDiff {
            plugin: self.name().to_string(),
            actions: vec![],
            metadata: DiffMetadata {
                timestamp: chrono::Utc::now().timestamp(),
                current_hash: "observed".into(),
                desired_hash: "observed".into(),
            },
        })
    }
    async fn apply_state(&self, diff: &StateDiff) -> Result<ApplyResult> {
        anyhow::ensure!(
            diff.actions.is_empty(),
            "tunnel state is observed; change it through set_open or close_connections"
        );
        Ok(ApplyResult {
            success: true,
            changes_applied: vec![],
            errors: vec![],
            checkpoint: None,
        })
    }
    async fn verify_state(&self, _desired: &Value) -> Result<bool> {
        Ok(true)
    }
    async fn create_checkpoint(&self) -> Result<Checkpoint> {
        Ok(Checkpoint {
            id: uuid::Uuid::new_v4().to_string(),
            plugin: self.name().to_string(),
            timestamp: chrono::Utc::now().timestamp(),
            state_snapshot: simd_json::serde::to_owned_value(TunnelState::default())?,
            backend_checkpoint: None,
        })
    }
    async fn rollback(&self, _checkpoint: &Checkpoint) -> Result<()> {
        anyhow::bail!("tunnel has no rollback surface; the door state is observed")
    }
    fn capabilities(&self) -> PluginCapabilities {
        PluginCapabilities {
            supports_rollback: false,
            supports_checkpoints: false,
            supports_verification: true,
            atomic_operations: false,
        }
    }
}

pub(crate) fn tunnel_schema() -> PluginSchema {
    use super::plugin_scaffold_helpers::{EmptyInput, method_decl_from_schemars_with_output};
    let root = serde_json::to_value(schemars::schema_for!(TunnelState)).expect("schema serializes");
    let mut schema = super::schemars_adapter::plugin_schema_from_json(
        "tunnel",
        "1.1.0",
        "Control-plane and browser tunnel doors: status and open/close controls only; bytes stay on the sockets",
        &root,
    );
    let example = simd_json::serde::to_owned_value(TunnelState {
        door: "10.0.0.2:8090".into(),
        socket: "/run/opdbus/tunnel/tunnel.sock".into(),
        open: true,
        ..TunnelState::default()
    })
    .expect("state serializes");
    super::schemars_adapter::apply_state_defaults(&mut schema, &example);
    schema.example = Some(example);
    schema.methods.insert(
        "status".into(),
        method_decl_from_schemars_with_output::<EmptyInput, TunnelState>(
            "status",
            SideEffect::Read,
            true,
            "tunnel.read",
            "obs.network.tunnel.status@v1",
        ),
    );
    schema.methods.insert(
        "set_open".into(),
        method_decl_from_schemars_with_output::<SetOpenInput, TunnelState>(
            "set_open",
            SideEffect::Mutation,
            true,
            "tunnel.admin",
            "mut.network.tunnel.set-open@v1",
        ),
    );
    schema.methods.insert(
        "close_connections".into(),
        method_decl_from_schemars_with_output::<CloseConnectionsInput, CloseConnectionsOutput>(
            "close_connections",
            SideEffect::Mutation,
            false,
            "tunnel.admin",
            "mut.network.tunnel.close-connections@v1",
        ),
    );
    for (id, description) in [
        ("tunnel.read", "Read the door tunnel's state."),
        (
            "tunnel.admin",
            "Open or close the door and drop its active connections.",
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
    schema
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn declares_status_and_controls_only() {
        let schema = tunnel_schema();
        let mut methods: Vec<&String> = schema.methods.keys().collect();
        methods.sort();
        assert_eq!(methods, ["close_connections", "set_open", "status"]);
        assert_eq!(schema.methods["status"].side_effect, SideEffect::Read);
    }

    #[test]
    fn browser_fields_publish_distinct_subids() {
        let schema = tunnel_schema();
        for field in [
            "browser_door",
            "browser_open",
            "browser_waiting",
            "browser_active",
        ] {
            let subid = format!("sch.software.plugin.tunnel.{}@v1", field.replace('_', "-"));
            assert_eq!(schema.subids.get(field), Some(&subid));
        }
    }

    #[test]
    fn controls_default_to_control_and_reject_unknown_doors() {
        assert_eq!(
            serde_json::from_str::<SetOpenInput>(r#"{"open":true}"#)
                .unwrap()
                .door,
            Door::Control
        );
        assert_eq!(
            serde_json::from_str::<CloseConnectionsInput>("{}")
                .unwrap()
                .door,
            Door::Control
        );
        assert_eq!(
            serde_json::from_str::<CloseConnectionsInput>(r#"{"door":"browser"}"#)
                .unwrap()
                .door,
            Door::Browser
        );
        assert!(serde_json::from_str::<SetOpenInput>(r#"{"door":"other","open":true}"#).is_err());
    }
}

inventory::submit! {
    crate::default_registry::PluginReg::new("tunnel", |_ctx| std::sync::Arc::new(TunnelPlugin))
}

// Source-owned Jev field context. Candidate classifications require review.
inventory::submit! {
    op_blob::field_context::PluginFieldContexts {
        plugin_id: "tunnel",
        contract_sha256: "8cf1658a3d9918f109a5c7a91544291e75e6ff9e42b39fb8384d5e38b3044a01",
        annotations_json: r####"{"version":2,"runs":[{"model":"jev-1.16.0","questions_sha256":"0a5160d4589820c736adc0a1d03bdc002aac6628ec8160ae26670c6a4ffa90a4","date":"2026-12-28","skill_sha256":"90ac7564176c66665ba7f279f1f29cb7f7c6940b7ce9f561eea10c66e3082520"}],"categories":["identifiers_references","enumerations_sets_choice","quantities","networking_infrastructure_systems","temporal_date_time","coding_vcs_software_architecture"],"types":["count","hostname","port","timestamp","container_ref"],"restricted_reasons":["network","personal"],"labels":[
{"run":0,"secret":["no",40,"contents"],"personal":["no",50,"contents"],"restricted":"no","targets":["method_input:close_connections#/methods/close_connections/args"]},
{"run":0,"category":0,"secret":["no",20,"model"],"personal":["no",30,"model"],"restricted":"no","targets":["method_input:close_connections#/methods/close_connections/args/$defs/Door","method_input:set_open#/methods/set_open/args/$defs/Door"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_input:close_connections#/methods/close_connections/args/additionalProperties"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_input:close_connections#/methods/close_connections/args/properties/door"]},
{"run":0,"secret":["unresolved",240,"contents"],"personal":["unresolved",80,"contents"],"restricted":"unresolved","targets":["method_input:set_open#/methods/set_open/args"]},
{"run":0,"secret":["no",140,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_input:set_open#/methods/set_open/args/additionalProperties"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:set_open#/methods/set_open/args/properties/door"]},
{"run":0,"category":1,"secret":["no",10,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_input:set_open#/methods/set_open/args/properties/open"]},
{"run":0,"secret":["no",60,"model"],"personal":["no",60,"model"],"restricted":"unresolved","targets":["method_input:status#/methods/status/args"]},
{"run":0,"secret":["no",40,"contents"],"personal":["no",30,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:close_connections#/methods/close_connections/returns"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:close_connections#/methods/close_connections/returns/$defs/TunnelState"]},
{"run":0,"secret":["no",60,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:close_connections#/methods/close_connections/returns/$defs/TunnelState/additionalProperties"]},
{"run":0,"category":2,"type":[0,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:close_connections#/methods/close_connections/returns/$defs/TunnelState/properties/active","method_result:set_open#/methods/set_open/returns/properties/active","method_result:status#/methods/status/returns/properties/active","state#/fields/active"]},
{"run":0,"category":2,"type":[0,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:close_connections#/methods/close_connections/returns/$defs/TunnelState/properties/browser_active","method_result:set_open#/methods/set_open/returns/properties/browser_active","method_result:status#/methods/status/returns/properties/browser_active","state#/fields/browser_active"]},
{"run":0,"category":3,"type":[1,930],"secret":["no",30,"model"],"personal":["no",10,"model"],"restricted":"yes","reasons":[0],"targets":["method_result:close_connections#/methods/close_connections/returns/$defs/TunnelState/properties/browser_door","method_result:set_open#/methods/set_open/returns/properties/browser_door","method_result:status#/methods/status/returns/properties/browser_door","state#/fields/browser_door"]},
{"run":0,"category":1,"secret":["no",10,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:close_connections#/methods/close_connections/returns/$defs/TunnelState/properties/browser_open","method_result:set_open#/methods/set_open/returns/properties/browser_open","method_result:status#/methods/status/returns/properties/browser_open","state#/fields/browser_open"]},
{"run":0,"category":2,"type":[0,1000],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:close_connections#/methods/close_connections/returns/$defs/TunnelState/properties/browser_waiting","method_result:set_open#/methods/set_open/returns/properties/browser_waiting","method_result:status#/methods/status/returns/properties/browser_waiting","state#/fields/browser_waiting"]},
{"run":0,"category":3,"type":[2,850],"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:close_connections#/methods/close_connections/returns/$defs/TunnelState/properties/door","method_result:set_open#/methods/set_open/returns/properties/door","method_result:status#/methods/status/returns/properties/door","state#/fields/door"]},
{"run":0,"category":4,"type":[3,1000],"secret":["no",0,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:close_connections#/methods/close_connections/returns/$defs/TunnelState/properties/oldest_active_since","method_result:set_open#/methods/set_open/returns/properties/oldest_active_since","method_result:status#/methods/status/returns/properties/oldest_active_since","state#/fields/oldest_active_since"]},
{"run":0,"category":1,"secret":["no",10,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:close_connections#/methods/close_connections/returns/$defs/TunnelState/properties/open","method_result:set_open#/methods/set_open/returns/properties/open","method_result:status#/methods/status/returns/properties/open","state#/fields/open"]},
{"run":0,"category":5,"secret":["no",60,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:close_connections#/methods/close_connections/returns/$defs/TunnelState/properties/socket","method_result:set_open#/methods/set_open/returns/properties/socket","method_result:status#/methods/status/returns/properties/socket","state#/fields/socket"]},
{"run":0,"category":2,"type":[0,1000],"secret":["no",0,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:close_connections#/methods/close_connections/returns/$defs/TunnelState/properties/waiting","method_result:set_open#/methods/set_open/returns/properties/waiting","method_result:status#/methods/status/returns/properties/waiting","state#/fields/waiting"]},
{"run":0,"category":0,"type":[4,860],"secret":["no",20,"contents"],"personal":["yes",10,"contents"],"restricted":"yes","reasons":[1],"targets":["method_result:close_connections#/methods/close_connections/returns/$defs/TunnelState/properties/waiting_uids","method_result:set_open#/methods/set_open/returns/properties/waiting_uids","method_result:status#/methods/status/returns/properties/waiting_uids","state#/fields/waiting_uids"]},
{"run":0,"category":0,"secret":["no",20,"model"],"personal":["no",100,"model"],"restricted":"no","targets":["method_result:close_connections#/methods/close_connections/returns/$defs/TunnelState/properties/waiting_uids/items"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:close_connections#/methods/close_connections/returns/additionalProperties"]},
{"run":0,"category":2,"type":[0,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:close_connections#/methods/close_connections/returns/properties/closed"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",10,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:close_connections#/methods/close_connections/returns/properties/state"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:set_open#/methods/set_open/returns"]},
{"run":0,"secret":["no",70,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:set_open#/methods/set_open/returns/additionalProperties"]},
{"run":0,"category":0,"secret":["no",30,"model"],"personal":["no",130,"model"],"restricted":"no","targets":["method_result:set_open#/methods/set_open/returns/properties/waiting_uids/items"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:status#/methods/status/returns"]},
{"run":0,"secret":["no",50,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:status#/methods/status/returns/additionalProperties"]},
{"run":0,"category":0,"secret":["no",20,"model"],"personal":["no",170,"model"],"restricted":"no","targets":["method_result:status#/methods/status/returns/properties/waiting_uids/items"]},
{"run":0,"category":0,"secret":["no",20,"panel"],"personal":["yes",490,"panel"],"restricted":"yes","reasons":[1],"targets":["state#/fields/waiting_uids/field_type/array"]}
]}"####,
    }
}
// End source-owned Jev field context.
