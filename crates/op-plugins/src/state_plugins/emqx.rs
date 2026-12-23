//! Standalone local EMQX broker plugin — GB.Emqx.
//!
//! This PluginSchema is the single typed present-state/control contract used
//! by D-Bus and generated/generic gRPC. EMQX ExHook callbacks remain a
//! separate `emqx.exhook.v3.HookProvider` protocol in `op-grpc-bridge`.
//! EMQX is not owned by, installed in, or coupled to Netmaker.

use super::plugin_scaffold_helpers::method_decl_from_schemars_with_output;
use anyhow::{Context, Result};
use async_trait::async_trait;
use op_state::{ApplyResult, Checkpoint, DiffMetadata, PluginCapabilities, StateDiff, StatePlugin};
use op_state_store::{CapabilityDecl, PluginSchema, SideEffect, SignalDecl};
use reqwest::Method;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use simd_json::OwnedValue as Value;
use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::time::Duration;
use zbus::{Connection, Proxy};

const PLUGIN_NAME: &str = "emqx";
const PLUGIN_VERSION: &str = "2.1.0";
const PLUGIN_CATEGORY: &str = "net";
const PLUGIN_DESCRIPTION: &str =
    "Standalone local EMQX broker: status, listeners, hooks, and fixed-service lifecycle";
const PLUGIN_DISPLAY_NAME: &str = "GB.Emqx";

pub const EMQX_RELEASE_VERSION: &str = "6.2.2";
pub const EMQX_SERVICE: &str = "emqx";
pub const EMQX_DATA_DIR: &str = "/var/lib/emqx";
pub const EMQX_CONFIG_DIR: &str = "/etc/emqx";
pub const EMQX_LOG_DIR: &str = "/var/log/emqx";
pub const EMQX_DASHBOARD_URL: &str = "http://127.0.0.1:18083";
pub const EMQX_API_BASE: &str = "http://127.0.0.1:18083/api/v5";
pub const EMQX_MQTT_TCP_BIND: &str = "127.0.0.1:1883";
/// Private WSS backend for the identity-gated wake relay on `10.0.0.2:8090`.
pub const EMQX_MQTT_WSS_HOST: &str = "127.0.0.1";
pub const EMQX_MQTT_WSS_PORT: u16 = 8085;
pub const EMQX_MQTT_WSS_BIND: &str = "127.0.0.1:8085";
/// Content-free wake topics. `<owner-key>` is the private-view owner key
/// (`sha256(principal, session, genesis)`), so the broker never sees an
/// identity. Payload is `{"seq": <scope revision>}` only.
pub const WAKE_TOPIC_PREFIX: &str = "opdbus/wake/";
/// Transport scope a SID1 must carry to open the doorbell.
pub const WAKE_TRANSPORT_SCOPE: &str = "mqtt";

/// `opdbus/wake/<owner-key>` for a valid owner key.
pub fn wake_topic(owner_key: &str) -> Result<String> {
    anyhow::ensure!(
        valid_owner_key(owner_key),
        "wake owner key must be 64 lowercase hex characters"
    );
    Ok(format!("{WAKE_TOPIC_PREFIX}{owner_key}"))
}

/// Retained topic carrying the toolset manifest derived from the sealed
/// catalog. It holds names only: which tools a connection may call is still
/// decided per call by the identity's grants.
pub const TOOLSETS_TOPIC: &str = "opdbus/toolsets";
/// Retained per-plugin method schemas, as sealed: `opdbus/schema/<plugin>`.
/// Names, arguments, results and the required capability per method; the
/// feed never grants the right to call them.
pub const SCHEMA_TOPIC_PREFIX: &str = "opdbus/schema/";
/// Retained per-plugin state snapshots plus live events:
/// `opdbus/state/<plugin>` (snapshot + generation) and
/// `opdbus/state/<plugin>/events` (per-commit receipts). Hints, not proof:
/// receipts and the sealed blobs stay authoritative.
pub const STATE_TOPIC_PREFIX: &str = "opdbus/state/";
const MAX_TOOLSETS: usize = 512;
const MAX_ANNOUNCED_TOOLS: usize = 16_384;
const MAX_TOOLSETS_PAYLOAD: usize = 1024 * 1024;

fn valid_toolset_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

pub fn valid_owner_key(owner_key: &str) -> bool {
    owner_key.len() == 64
        && owner_key
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
pub const EXHOOK_PROTO: &str = "emqx.exhook.v3";
pub const EXHOOK_SERVICE: &str = "emqx.exhook.v3.HookProvider";
pub const EXHOOK_SERVER_NAME: &str = "opdbus";
pub const EXHOOK_TARGET: &str = "https://127.0.0.1:9000";

const API_KEY_FILE: &str = "/etc/opdbus/secrets/emqx-api-key";
const API_SECRET_FILE: &str = "/etc/opdbus/secrets/emqx-api-secret";
const RUNIT_BUS_NAME: &str = "org.opdbus.v1.plugins.runit";
const RUNIT_OBJECT_PATH: &str = "/org/opdbus/v1/plugins/runit";
const RUNIT_INTERFACE: &str = "org.opdbus.v1.plugins.runit";
const API_RESPONSE_LIMIT: usize = 1024 * 1024;

/// HookSpec names advertised by the bridge. Configuration accepts exactly this
/// set because the ExHook protocol does not support a caller-selected subset.
pub const REGISTERED_HOOKS: &[&str] = &[
    "client.connect",
    "client.connack",
    "client.connected",
    "client.disconnected",
    "client.authenticate",
    "client.authorize",
    "client.subscribe",
    "client.unsubscribe",
    "session.created",
    "session.subscribed",
    "session.unsubscribed",
    "session.resumed",
    "session.discarded",
    "session.takenover",
    "session.terminated",
    "message.publish",
    "message.delivered",
    "message.acked",
    "message.dropped",
];

/// Metadata-only observation of the authenticated broker's ExHook callback.
/// References are digests, not MQTT identities or reusable credentials. Broker
/// message bodies must never enter the globally visible accountability stream.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BrokerEvent {
    pub event_type: String,
    pub client_ref: String,
    pub topic_ref: Option<String>,
    pub detail_ref: Option<String>,
}

pub const BROKER_EVENT_SIGNAL: &str = "broker_event";
pub const BROKER_EVENT_SUBID: &str = "evt.network.emqx.broker-event@v1";

fn typed_input<T: serde::de::DeserializeOwned>(args: &JsonValue) -> Result<T> {
    serde_json::from_value(if args.is_null() {
        JsonValue::Object(Default::default())
    } else {
        args.clone()
    })
    .map_err(|error| anyhow::anyhow!("emqx method input does not match its schema: {error}"))
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct EmqxDeclaredListener {
    pub id: String,
    pub r#type: String,
    pub bind: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct EmqxExhookDeclaration {
    pub proto: String,
    pub service: String,
    pub server_name: String,
    pub target: String,
    pub transport: String,
    pub registered_hooks: Vec<String>,
}

/// Deterministic declared state. No live probe or credential is allowed here;
/// schema generation and blob sealing must produce identical output offline.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[schemars(extend("x-oscal-subid" = "sch.software.plugin.emqx.schema@v3"))]
#[schemars(extend("x-oscal-category" = "network"))]
#[schemars(extend("x-immutable-paths" = ["software", "service_name", "data_dir", "config_dir", "log_dir", "api_base"]))]
pub struct EmqxState {
    pub software: String,
    pub plugin_version: String,
    pub broker_version: String,
    pub service_name: String,
    pub data_dir: String,
    pub config_dir: String,
    pub log_dir: String,
    pub dashboard_url: String,
    pub api_base: String,
    pub listeners: Vec<EmqxDeclaredListener>,
    pub exhook: EmqxExhookDeclaration,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4ef0ae34b71e8d2478193bdd5848d4b7215cc10a84a4750637f3eebf6f7d050d","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// EMQX's MCP Bridge is intentionally not installed. The only external
    /// MCP endpoint is the bridge-owned `https://10.0.0.2:8090/mcp`.
    pub mcp_gateway_installed: bool,
}

impl EmqxState {
    pub fn declared() -> Self {
        Self {
            software: "emqx".to_string(),
            plugin_version: PLUGIN_VERSION.to_string(),
            broker_version: EMQX_RELEASE_VERSION.to_string(),
            service_name: EMQX_SERVICE.to_string(),
            data_dir: EMQX_DATA_DIR.to_string(),
            config_dir: EMQX_CONFIG_DIR.to_string(),
            log_dir: EMQX_LOG_DIR.to_string(),
            dashboard_url: EMQX_DASHBOARD_URL.to_string(),
            api_base: EMQX_API_BASE.to_string(),
            listeners: vec![
                EmqxDeclaredListener {
                    id: "tcp:default".to_string(),
                    r#type: "tcp".to_string(),
                    bind: EMQX_MQTT_TCP_BIND.to_string(),
                },
                EmqxDeclaredListener {
                    id: "wss:wake".to_string(),
                    r#type: "wss".to_string(),
                    bind: EMQX_MQTT_WSS_BIND.to_string(),
                },
            ],
            exhook: EmqxExhookDeclaration {
                proto: EXHOOK_PROTO.to_string(),
                service: EXHOOK_SERVICE.to_string(),
                server_name: EXHOOK_SERVER_NAME.to_string(),
                target: EXHOOK_TARGET.to_string(),
                transport: "loopback_mtls".to_string(),
                registered_hooks: REGISTERED_HOOKS
                    .iter()
                    .map(|hook| (*hook).to_string())
                    .collect(),
            },
            mcp_gateway_installed: false,
        }
    }
}

pub struct EmqxPlugin;

impl EmqxPlugin {
    pub fn new() -> Self {
        Self
    }

    pub fn current_state() -> EmqxState {
        EmqxState::declared()
    }
}

impl Default for EmqxPlugin {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone)]
struct EmqxNativeTransport {
    runit_connection: Option<Connection>,
    api_base: String,
    api_credentials: Option<(String, String)>,
}

impl EmqxNativeTransport {
    fn production() -> Self {
        Self {
            runit_connection: None,
            api_base: EMQX_API_BASE.to_string(),
            api_credentials: None,
        }
    }

    async fn runit_connection(&self) -> Result<Connection> {
        match &self.runit_connection {
            Some(connection) => Ok(connection.clone()),
            None => Connection::system()
                .await
                .context("runit D-Bus boundary is unavailable"),
        }
    }

    fn credentials(&self) -> Result<(String, String)> {
        match &self.api_credentials {
            Some(credentials) => Ok(credentials.clone()),
            None => api_credentials_from_files(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct GetStatusInput {}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct GetStatusOutput {
    pub running: bool,
    pub pid: Option<u32>,
    pub uptime_seconds: Option<u64>,
    pub version: String,
    pub node_name: String,
    pub cluster_status: String,
    pub data_dir: String,
    pub config_dir: String,
    pub listeners_active: usize,
    pub connections_current: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct GetMcpStatusInput {}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct GetMcpStatusOutput {
    pub gateway_installed: bool,
    pub gateway_enabled: bool,
    pub gateway_version: Option<String>,
    pub topic_prefix: Option<String>,
    pub internal_transport_only: bool,
    pub external_mcp_endpoint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct EmqxListener {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"d8adf753fa1a35ecec56fcacc3dfd2477ca5cc81a37a184cd85c9e70204264eb","st":[57,810,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub id: String,
    pub r#type: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[20,980],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"351f09ccc0fdf410a5ea1edba401348591355aba6a642eed825ea1d1c16d2c99","st":[66,510,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub bind: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"adf351da385ab0055ff99062acf659eeaf3d598f8a35bbe1d536dc66bb0c968a","st":[1,940,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ pub running: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"ad332a8d202ecc976a1645535bdda3549653b7011c2b241d674df1b95fcb7d4a","st":[8,850,3],"unstructured":"no","semantic_type_hint":"count"} */ pub current_connections: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"d05a1ff5567b9c170ce5fabc94ac7cf909945743b5482d0f80b068343d559ad2","st":[8,900,3],"unstructured":"no","semantic_type_hint":"count"} */ pub max_connections: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e627b8f8f21e8424ec8e76938adf0e6cb6ae99795907427d322c657762ab38c6","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ pub is_loopback_or_uds: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct ListListenersInput {}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ListListenersOutput {
    pub listeners: Vec<EmqxListener>,
    pub total_connections: u64,
    pub all_loopback_or_uds: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct EmqxExhookServer {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"infrastructure","ip":[20,980],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5b54755d1a79971dcab59b22f946db9eb916deb18c671c7d202396614e4cd624","st":[66,460,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"infrastructure","ip":[30,970],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"02cebbd33ccdd6c698ab0ecc9dd1f3f55232d9ed8432cb732c5a02333d11ec35","st":[71,960,1],"unstructured":"yes","semantic_type_hint":"uri"} */ pub url: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"9e3937edb4dcfa7d9f67952efb8c42024c0a9c50500a3efb1037b40a33bc0f21","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ pub enable: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"921844d47fba1082f65f32b10e7ebae4b7d3d93b4e5284b4cfe3bc1daae079f0","st":[64,960,1],"unstructured":"yes","semantic_type_hint":"status"} */ pub status: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"infrastructure","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b77cacd15b58f37812e7e21275694161f9a13b9aed763cad665430cc10d01ddb","st":[3,1000,3],"unstructured":"yes","semantic_type_hint":"collection"} */ pub hooks: Vec<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ea98869e8ed8c0f277f40b8c280305bec8ffd6566ce4ea96387428d7dbdb3c3c","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ pub is_local: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"identity_access","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"492464a4efdf767f3d51174bde03270c86855d8a6e332672717a2c0e057d6dfe","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ pub transport_authenticated: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct ListHooksInput {}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ListHooksOutput {
    pub exhook_servers: Vec<EmqxExhookServer>,
    pub total_hooks: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct GetHookStatusInput {
    pub server_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct GetHookStatusOutput {
    pub server: Option<EmqxExhookServer>,
    pub found: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ExhookTarget {
    /// The pinned EMQX release accepts only HTTP(S) ExHook URLs, so the local
    /// production transport is loopback TLS with a dedicated client identity.
    LoopbackMtls,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ConfigureHooksInput {
    pub server_name: String,
    pub target: ExhookTarget,
    pub enable: bool,
    pub hooks: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ConfigureHooksOutput {
    pub configured: bool,
    pub server_name: String,
    pub is_local: bool,
    pub message: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct StartInput {}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct StartOutput {
    pub started: bool,
    pub pid: Option<u32>,
    pub uptime_seconds: Option<u64>,
    pub node_name: String,
    pub message: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct StopInput {}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct StopOutput {
    pub stopped: bool,
    pub was_running: bool,
    pub message: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct RestartInput {}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct RestartOutput {
    pub restarted: bool,
    pub pid: Option<u32>,
    pub uptime_seconds: Option<u64>,
    pub node_name: String,
    pub previous_uptime: Option<u64>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PublishWakeInput {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"yes","review_required":true,"routing":{"confidence":760,"context":"identity_access","decisions":{"direct_pii":[840,2290],"linkable_pii":[840,2290],"restricted":[820,2430]},"ip":[30,980],"pii":[340,650]},"rubric":"field-context-v5-semantic-choice","secret":"yes","semantic_role":"credential","source_fingerprint":"935a880f7ca3a18d0af179d77329ba1101e5e2dc541bc07aa1d575eab535b527","st":[10,500,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Private-view owner key; the topic is derived from it, never chosen.
    pub owner_key: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"workflow_operation","ip":[10,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b07c1c402881d28842ebfefc142321318812e3d641a4b120f90f743bf76a178d","st":[76,790,3],"unstructured":"no","semantic_type_hint":"version"} */ /// Scope revision that was committed to SHM before this wake.
    pub seq: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct PublishWakeOutput {
    pub topic: String,
    pub published: bool,
    pub message_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AnnouncedToolset {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"structural_metadata","ip":[20,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"8ebfdb054c164344cbd7a57ae1a820063144791d7386e74681a34b10df5dc5f0","st":[57,750,3],"unstructured":"unresolved","semantic_type_hint":"resource_identifier"} */ /// Set id: `[A-Za-z0-9_.-]`, at most 128 bytes.
    pub id: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_49","chunk_sha256":"07fdc98461e6826746d660691193ccf06124a8bb4dadb2a3c45757c1def3f99e","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":210,"context":"arbitrary_content"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"62c27f80843831e5eb1027fa0dda3627586bb71c600b9b2d87d88fd8d7b44b00","st":[66,850,3],"unstructured":"yes","semantic_type_hint":"text"} */ pub title: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"arbitrary_content","ip":[60,940],"pii":[330,680]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"734b198276bc137426d1b95e9a5ab7881a684a2831861ca396c2dd5b5ab316c0","st":[14,960,1],"unstructured":"yes","semantic_type_hint":"description"} */ #[serde(default)]
    pub description: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"code_schema","ip":[40,960],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"95664285b8a1a5f3091380874001507e3c099d6ff843501bed1462074d51c9b2","st":[3,990,3],"unstructured":"yes","semantic_type_hint":"collection"} */ /// MCP tool names in this set.
    pub tools: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PublishToolsetsInput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"structural_metadata","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"f4fdde7cbf7ed597910967123e19fd5e15d4fa5714d98775f9670abdf47b515f","st":[26,990,3],"unstructured":"yes","semantic_type_hint":"hash_digest"} */ /// Content hash of the captured view the sets were derived from.
    pub view_id: String,
    pub sets: Vec<AnnouncedToolset>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct PublishToolsetsOutput {
    pub topic: String,
    pub published: bool,
    pub message_id: Option<String>,
    pub sets: usize,
    pub tools: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct KickClientInput {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_501fd17bf51db5d87b4098e1_structured-v2_455","chunk_sha256":"42c308f3fee94ae44c23a2c9ce2a16bcf70412c8227263147498d10d14266277","source_sha256":"315eab4d8dab69940b20f818f476416be8b990eb18233a0e761b3126a53da626","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_501fd17bf51db5d87b4098e1"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":620,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"a89e79439c6388bc067c683715b370616f47b245b25d1ec4283f998da1a7574c","st":[57,560,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// MQTT client id to disconnect (a revoked sled's doorbell connection).
    pub client_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct KickClientOutput {
    pub kicked: bool,
    pub was_connected: bool,
}

/// MQTT topic prefix for tool-use acknowledgement receipts.
pub const TOOL_ACK_PREFIX: &str = "opdbus/ack/";

/// Parse a tool-use acknowledgement from an EMQX message payload.
/// Returns (owner_key, turn_id) on success, None if the payload is malformed.
pub fn parse_tool_use_ack(payload: &str) -> Option<(String, String)> {
    let parsed: serde_json::Value = serde_json::from_str(payload).ok()?;
    let owner_key = parsed["owner_key"].as_str()?;
    let turn_id = parsed["turn_id"].as_str()?;
    // owner_key is 64 hex chars (sha256 hex)
    if owner_key.len() != 64 || !owner_key.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    if turn_id.is_empty() {
        return None;
    }
    Some((owner_key.to_string(), turn_id.to_string()))
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PublishResponderWakeInput {
    /// Exact verified responder principal/session/genesis owner key.
    pub responder_owner_key: String,
    /// The request/turn ID the responder should claim.
    pub request_id: String,
    /// Owner key of the requester (sha256 of their principal).
    pub owner_key: String,
    /// Principal ID of the requester (for response routing).
    pub owner_principal_id: String,
    /// Conversation ID (for chat turns).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub conversation_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct PublishResponderWakeOutput {
    pub topic: String,
    pub published: bool,
    pub message_id: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct RunitStatus {
    active_state: String,
    main_pid: Option<u32>,
    up_time: Option<String>,
}

impl RunitStatus {
    fn running(&self) -> bool {
        self.active_state == "active"
    }

    fn uptime_seconds(&self) -> Option<u64> {
        self.up_time.as_deref().and_then(parse_uptime_seconds)
    }
}

fn parse_uptime_seconds(value: &str) -> Option<u64> {
    let token = value.split_whitespace().next()?;
    token.trim_end_matches('s').parse().ok()
}

async fn runit_status(transport: &EmqxNativeTransport) -> Result<RunitStatus> {
    let connection = transport.runit_connection().await?;
    let proxy = Proxy::new(
        &connection,
        RUNIT_BUS_NAME,
        RUNIT_OBJECT_PATH,
        RUNIT_INTERFACE,
    )
    .await
    .context("runit D-Bus proxy creation failed")?;
    let encoded: String = proxy
        .call("Status", &(EMQX_SERVICE,))
        .await
        .context("runit D-Bus status call failed")?;
    serde_json::from_str(&encoded).context("runit D-Bus returned an invalid status document")
}

/// `action` is the D-Bus member name, which is CamelCase on the wire: the
/// runit service declares `async fn start/stop/restart`, and zbus's
/// `#[interface]` macro converts those to `Start`/`Stop`/`Restart`. `Proxy::call`
/// sends the literal member name it is given, so the caller must match the
/// converted spelling exactly or the call fails with UnknownMethod.
async fn runit_lifecycle(transport: &EmqxNativeTransport, action: &'static str) -> Result<String> {
    debug_assert!(matches!(action, "Start" | "Stop" | "Restart"));
    let connection = transport.runit_connection().await?;
    let proxy = Proxy::new(
        &connection,
        RUNIT_BUS_NAME,
        RUNIT_OBJECT_PATH,
        RUNIT_INTERFACE,
    )
    .await
    .context("runit D-Bus proxy creation failed")?;
    let (success, message): (bool, String) = proxy
        .call(action, &(EMQX_SERVICE,))
        .await
        .with_context(|| format!("runit D-Bus {action} call failed"))?;
    if !success {
        anyhow::bail!("runit D-Bus rejected EMQX {action}: {message}");
    }
    Ok(message)
}

fn api_client() -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(2))
        .timeout(Duration::from_secs(5))
        .build()
        .context("failed to construct bounded EMQX API client")
}

fn api_credentials_from_files() -> Result<(String, String)> {
    let key =
        std::fs::read_to_string(API_KEY_FILE).context("EMQX management API key is unavailable")?;
    let secret = std::fs::read_to_string(API_SECRET_FILE)
        .context("EMQX management API secret is unavailable")?;
    let key = key.trim().to_string();
    let secret = secret.trim().to_string();
    if key.is_empty() || secret.is_empty() {
        anyhow::bail!("EMQX management API credential is empty");
    }
    Ok((key, secret))
}

async fn emqx_api(
    transport: &EmqxNativeTransport,
    method: Method,
    path: &str,
    body: Option<JsonValue>,
) -> Result<JsonValue> {
    let (api_key, api_secret) = transport.credentials()?;
    let url = format!("{}{path}", transport.api_base.trim_end_matches('/'));
    let mut request = api_client()?
        .request(method, &url)
        .basic_auth(api_key, Some(api_secret));
    if let Some(body) = body {
        request = request.json(&body);
    }
    let mut response = request
        .send()
        .await
        .with_context(|| format!("EMQX API request to {path} failed"))?;
    let status = response.status();
    if !status.is_success() {
        anyhow::bail!("EMQX API request to {path} returned HTTP {status}");
    }
    if response
        .content_length()
        .is_some_and(|length| length > API_RESPONSE_LIMIT as u64)
    {
        anyhow::bail!("EMQX API response from {path} exceeded the size limit");
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .with_context(|| format!("EMQX API response from {path} could not be read"))?
    {
        if chunk.len() > API_RESPONSE_LIMIT.saturating_sub(bytes.len()) {
            anyhow::bail!("EMQX API response from {path} exceeded the size limit");
        }
        bytes.extend_from_slice(&chunk);
    }
    if bytes.is_empty() {
        return Ok(serde_json::json!({}));
    }
    serde_json::from_slice(&bytes)
        .with_context(|| format!("EMQX API response from {path} was not valid JSON"))
}

fn response_array(value: &JsonValue) -> Result<&[JsonValue]> {
    value
        .as_array()
        .or_else(|| value.get("data").and_then(JsonValue::as_array))
        .map(Vec::as_slice)
        .ok_or_else(|| anyhow::anyhow!("EMQX API returned a non-array inventory"))
}

fn string_field(value: &JsonValue, names: &[&str]) -> Option<String> {
    names
        .iter()
        .find_map(|name| value.get(*name).and_then(JsonValue::as_str))
        .map(str::to_string)
}

fn u64_field(value: &JsonValue, names: &[&str]) -> u64 {
    names
        .iter()
        .find_map(|name| {
            value
                .get(*name)
                .and_then(|field| field.as_u64().or_else(|| field.as_str()?.parse().ok()))
        })
        .unwrap_or(0)
}

fn local_endpoint(value: &str) -> bool {
    if value.starts_with("unix:") || value.starts_with('/') {
        return true;
    }
    let address = value
        .strip_prefix("http://")
        .or_else(|| value.strip_prefix("https://"))
        .unwrap_or(value);
    address
        .parse::<SocketAddr>()
        .map(|address| address.ip().is_loopback())
        .unwrap_or(false)
}

fn listener_running(item: &JsonValue) -> bool {
    fn status_running(value: &JsonValue) -> Option<bool> {
        value
            .get("running")
            .and_then(JsonValue::as_bool)
            .or_else(|| {
                value.get("status").and_then(|status| {
                    status
                        .as_bool()
                        .or_else(|| status.as_str().map(|value| value == "running"))
                        .or_else(|| status.as_object().and_then(|_| status_running(status)))
                })
            })
    }
    let node_status_running = item
        .get("node_status")
        .and_then(JsonValue::as_array)
        .is_some_and(|nodes| nodes.iter().any(|node| status_running(node) == Some(true)));
    if node_status_running {
        return true;
    }
    item.get("running")
        .and_then(JsonValue::as_bool)
        .or_else(|| item.get("status").and_then(status_running))
        .or_else(|| item.get("enable").and_then(JsonValue::as_bool))
        .unwrap_or(false)
}

fn listener_status_field(item: &JsonValue, field_names: &[&str]) -> u64 {
    let direct = u64_field(item, field_names);
    if direct != 0 {
        return direct;
    }
    item.get("status")
        .map(|status| u64_field(status, field_names))
        .unwrap_or(0)
}

fn listener_current_connections(item: &JsonValue) -> u64 {
    let direct = listener_status_field(item, &["current_connections", "current_conns"]);
    if direct != 0 {
        return direct;
    }
    item.get("node_status")
        .and_then(JsonValue::as_array)
        .map(|nodes| {
            nodes
                .iter()
                .map(|node| listener_status_field(node, &["current_connections", "current_conns"]))
                .sum()
        })
        .unwrap_or(0)
}

fn listener_endpoint_allowed(item: &JsonValue, bind: &str, running: bool) -> bool {
    if bind == ":0" || bind.ends_with(":0") {
        return item.get("enable").and_then(JsonValue::as_bool) == Some(false) && !running;
    }
    local_endpoint(bind)
}

async fn publish_wake(
    transport: &EmqxNativeTransport,
    input: PublishWakeInput,
) -> Result<PublishWakeOutput> {
    let topic = wake_topic(&input.owner_key)?;
    let response = emqx_api(
        transport,
        Method::POST,
        "/publish",
        Some(serde_json::json!({
            "topic": topic,
            "payload": serde_json::json!({"seq": input.seq}).to_string(),
            "qos": 1,
            "retain": false,
        })),
    )
    .await
    .context("EMQX wake publish failed")?;
    Ok(PublishWakeOutput {
        topic,
        published: true,
        message_id: string_field(&response, &["id"]),
    })
}

async fn publish_responder_wake(
    transport: &EmqxNativeTransport,
    input: PublishResponderWakeInput,
) -> Result<PublishResponderWakeOutput> {
    let topic = wake_topic(&input.responder_owner_key)?;
    let payload = serde_json::json!({
        "request_id": input.request_id,
        "owner_key": input.owner_key,
        "owner_principal_id": input.owner_principal_id,
        "conversation_id": input.conversation_id,
    });
    let response = emqx_api(
        transport,
        Method::POST,
        "/publish",
        Some(serde_json::json!({
            "topic": topic,
            "payload": payload.to_string(),
            "qos": 1,
            "retain": false,
        })),
    )
    .await
    .context("EMQX responder wake publish failed")?;
    Ok(PublishResponderWakeOutput {
        topic,
        published: true,
        message_id: string_field(&response, &["id"]),
    })
}

/// The toolset manifest, bounded and name-checked before it reaches the
/// broker.
fn toolsets_payload(input: &PublishToolsetsInput) -> Result<(String, usize)> {
    anyhow::ensure!(
        input.view_id.len() == 64
            && input
                .view_id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "view id must be 64 lowercase hex characters"
    );
    anyhow::ensure!(
        input.sets.len() <= MAX_TOOLSETS,
        "at most {MAX_TOOLSETS} toolsets"
    );
    let mut ids = std::collections::HashSet::new();
    let mut tools = 0usize;
    for set in &input.sets {
        anyhow::ensure!(valid_toolset_id(&set.id), "invalid toolset id {:?}", set.id);
        anyhow::ensure!(
            ids.insert(set.id.as_str()),
            "duplicate toolset id {}",
            set.id
        );
        anyhow::ensure!(
            set.title.len() <= 256 && set.description.len() <= 2048,
            "toolset {} title or description too long",
            set.id
        );
        for tool in &set.tools {
            anyhow::ensure!(valid_toolset_id(tool), "invalid tool name {tool:?}");
        }
        tools += set.tools.len();
    }
    anyhow::ensure!(
        tools <= MAX_ANNOUNCED_TOOLS,
        "at most {MAX_ANNOUNCED_TOOLS} announced tools"
    );
    let payload = serde_json::json!({
        "view_id": input.view_id,
        "sets": input.sets,
    })
    .to_string();
    anyhow::ensure!(
        payload.len() <= MAX_TOOLSETS_PAYLOAD,
        "toolset manifest exceeds {MAX_TOOLSETS_PAYLOAD} bytes"
    );
    Ok((payload, tools))
}

async fn publish_toolsets(
    transport: &EmqxNativeTransport,
    input: PublishToolsetsInput,
) -> Result<PublishToolsetsOutput> {
    let (payload, tools) = toolsets_payload(&input)?;
    let response = emqx_api(
        transport,
        Method::POST,
        "/publish",
        Some(serde_json::json!({
            "topic": TOOLSETS_TOPIC,
            "payload": payload,
            "qos": 1,
            "retain": true,
        })),
    )
    .await
    .context("EMQX toolset publish failed")?;
    Ok(PublishToolsetsOutput {
        topic: TOOLSETS_TOPIC.to_string(),
        published: true,
        message_id: string_field(&response, &["id"]),
        sets: input.sets.len(),
        tools,
    })
}

async fn kick_client(
    transport: &EmqxNativeTransport,
    input: KickClientInput,
) -> Result<KickClientOutput> {
    anyhow::ensure!(
        !input.client_id.is_empty()
            && input.client_id.len() <= 256
            && !input
                .client_id
                .chars()
                .any(|c| c.is_control() || matches!(c, '/' | '?' | '#' | '%')),
        "client id must be a bounded MQTT client id"
    );
    let path = format!("/clients/{}", input.client_id);
    match emqx_api(transport, Method::DELETE, &path, None).await {
        Ok(_) => Ok(KickClientOutput {
            kicked: true,
            was_connected: true,
        }),
        Err(error) if error.to_string().contains("HTTP 404") => Ok(KickClientOutput {
            kicked: false,
            was_connected: false,
        }),
        Err(error) => Err(error.context("EMQX client kick failed")),
    }
}

async fn query_listeners(transport: &EmqxNativeTransport) -> Result<ListListenersOutput> {
    let status = runit_status(transport).await?;
    if !status.running() {
        let listeners = EmqxState::declared()
            .listeners
            .into_iter()
            .map(|listener| EmqxListener {
                id: listener.id,
                r#type: listener.r#type,
                is_loopback_or_uds: local_endpoint(&listener.bind),
                bind: listener.bind,
                running: false,
                current_connections: 0,
                max_connections: 0,
            })
            .collect::<Vec<_>>();
        return Ok(ListListenersOutput {
            all_loopback_or_uds: listeners.iter().all(|listener| listener.is_loopback_or_uds),
            listeners,
            total_connections: 0,
        });
    }

    let payload = emqx_api(transport, Method::GET, "/listeners", None).await?;
    let listeners = response_array(&payload)?
        .iter()
        .map(|item| {
            let id = string_field(item, &["id", "name"]).unwrap_or_else(|| "unknown".into());
            let listener_type = string_field(item, &["type"])
                .or_else(|| id.split(':').next().map(str::to_string))
                .unwrap_or_else(|| "unknown".into());
            let bind = string_field(item, &["bind", "listen_on"]).unwrap_or_default();
            let running = listener_running(item);
            EmqxListener {
                id,
                r#type: listener_type,
                // `:0` is acceptable only when the API proves that it is not
                // running. An active port-zero listener is an ephemeral
                // socket and must fail the local-only policy.
                is_loopback_or_uds: listener_endpoint_allowed(item, &bind, running),
                bind,
                running,
                current_connections: listener_current_connections(item),
                max_connections: listener_status_field(item, &["max_connections", "max_conns"]),
            }
        })
        .collect::<Vec<_>>();
    let total_connections = listeners
        .iter()
        .map(|listener| listener.current_connections)
        .sum();
    let all_loopback_or_uds = listeners.iter().all(|listener| listener.is_loopback_or_uds);
    if !all_loopback_or_uds {
        anyhow::bail!("EMQX reported a listener outside loopback/UDS policy");
    }
    Ok(ListListenersOutput {
        listeners,
        total_connections,
        all_loopback_or_uds,
    })
}

fn exhook_from_json(item: &JsonValue) -> EmqxExhookServer {
    let url = string_field(item, &["url"]).unwrap_or_default();
    let ssl = &item["ssl"];
    let transport_authenticated = url == EXHOOK_TARGET
        && ssl["enable"].as_bool() == Some(true)
        && ssl["verify"].as_str() == Some("verify_peer")
        && ssl["cacertfile"].as_str() == Some("/etc/emqx/certs/opdbus-ca.crt")
        && ssl["certfile"].as_str() == Some("/etc/emqx/certs/emqx-exhook-client.crt")
        && ssl["keyfile"].as_str() == Some("/etc/emqx/certs/emqx-exhook-client.key");
    let status = item["node_status"]
        .as_array()
        .filter(|nodes| !nodes.is_empty())
        .map(|nodes| {
            if nodes
                .iter()
                .all(|node| node["status"].as_str() == Some("connected"))
            {
                "connected"
            } else {
                "disconnected"
            }
        })
        .unwrap_or("unknown");
    EmqxExhookServer {
        name: string_field(item, &["name"]).unwrap_or_default(),
        is_local: local_endpoint(&url),
        transport_authenticated,
        url,
        enable: item
            .get("enable")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false),
        status: status.into(),
        hooks: item["hooks"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|hook| hook["name"].as_str().map(str::to_string))
            .collect(),
    }
}

async fn query_hooks(transport: &EmqxNativeTransport) -> Result<ListHooksOutput> {
    let status = runit_status(transport).await?;
    if !status.running() {
        return Ok(ListHooksOutput {
            exhook_servers: vec![],
            total_hooks: 0,
        });
    }
    let payload = emqx_api(transport, Method::GET, "/exhooks", None).await?;
    let servers = response_array(&payload)?
        .iter()
        .map(exhook_from_json)
        .collect::<Vec<_>>();
    if servers
        .iter()
        .any(|server| !server.is_local || !server.transport_authenticated)
    {
        anyhow::bail!("EMQX reported an unauthenticated or non-local ExHook target");
    }
    Ok(ListHooksOutput {
        total_hooks: servers.iter().map(|server| server.hooks.len()).sum(),
        exhook_servers: servers,
    })
}

fn validate_hook_selection(input: &ConfigureHooksInput) -> Result<()> {
    if input.server_name != EXHOOK_SERVER_NAME {
        anyhow::bail!("only the fixed 'opdbus' ExHook server may be configured");
    }
    if input.target != ExhookTarget::LoopbackMtls {
        anyhow::bail!("unsupported ExHook transport");
    }
    let requested = input.hooks.iter().cloned().collect::<BTreeSet<_>>();
    let allowed = REGISTERED_HOOKS
        .iter()
        .map(|hook| (*hook).to_string())
        .collect::<BTreeSet<_>>();
    if requested != allowed || requested.len() != input.hooks.len() {
        anyhow::bail!("hooks must be the exact supported HookProvider hook set");
    }
    Ok(())
}

async fn configure_hooks(
    transport: &EmqxNativeTransport,
    input: ConfigureHooksInput,
) -> Result<ConfigureHooksOutput> {
    validate_hook_selection(&input)?;
    let body = serde_json::json!({
        "name": EXHOOK_SERVER_NAME,
        "url": EXHOOK_TARGET,
        "enable": input.enable,
        "request_timeout": "5s",
        "failed_action": "ignore",
        "auto_reconnect": "5s",
        "pool_size": 4,
        "ssl": {
            "enable": true,
            "verify": "verify_peer",
            "cacertfile": "/etc/emqx/certs/opdbus-ca.crt",
            "certfile": "/etc/emqx/certs/emqx-exhook-client.crt",
            "keyfile": "/etc/emqx/certs/emqx-exhook-client.key"
        }
    });
    let _ = emqx_api(transport, Method::PUT, "/exhooks/opdbus", Some(body)).await?;
    let verified = query_hooks(transport)
        .await?
        .exhook_servers
        .into_iter()
        .find(|server| server.name == EXHOOK_SERVER_NAME)
        .ok_or_else(|| anyhow::anyhow!("EMQX did not return the configured ExHook server"))?;
    if verified.enable != input.enable || !verified.is_local || !verified.transport_authenticated {
        anyhow::bail!("EMQX ExHook verification did not match the requested local mTLS state");
    }
    Ok(ConfigureHooksOutput {
        configured: true,
        server_name: EXHOOK_SERVER_NAME.to_string(),
        is_local: true,
        message: "EMQX accepted and verified the fixed loopback-mTLS ExHook configuration"
            .to_string(),
    })
}

async fn query_status(transport: &EmqxNativeTransport) -> Result<GetStatusOutput> {
    let runit = runit_status(transport).await?;
    if !runit.running() {
        return Ok(GetStatusOutput {
            running: false,
            pid: None,
            uptime_seconds: runit.uptime_seconds(),
            version: EMQX_RELEASE_VERSION.to_string(),
            node_name: "emqx@127.0.0.1".to_string(),
            cluster_status: "stopped".to_string(),
            data_dir: EMQX_DATA_DIR.to_string(),
            config_dir: EMQX_CONFIG_DIR.to_string(),
            listeners_active: 0,
            connections_current: 0,
        });
    }
    // /status defaults to plain text in pinned EMQX 6.2.2. The health JSON
    // omits the version, which must come from the actual node inventory.
    let api = emqx_api(transport, Method::GET, "/status?format=json", None).await?;
    let nodes = emqx_api(transport, Method::GET, "/nodes", None).await?;
    let node_name = api["node_name"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("EMQX health response has no node_name"))?;
    let node = response_array(&nodes)?
        .iter()
        .find(|node| node["node"].as_str() == Some(node_name))
        .ok_or_else(|| anyhow::anyhow!("EMQX health node is absent from node inventory"))?;
    let version = node["version"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("EMQX node inventory has no version"))?;
    let app_status = api["app_status"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("EMQX health response has no app_status"))?;
    let listeners = query_listeners(transport).await?;
    Ok(GetStatusOutput {
        running: app_status == "running" && node["node_status"].as_str() == Some("running"),
        pid: runit.main_pid,
        uptime_seconds: runit.uptime_seconds(),
        version: version.into(),
        node_name: node_name.into(),
        cluster_status: app_status.into(),
        data_dir: EMQX_DATA_DIR.to_string(),
        config_dir: EMQX_CONFIG_DIR.to_string(),
        listeners_active: listeners
            .listeners
            .iter()
            .filter(|listener| listener.running)
            .count(),
        connections_current: listeners.total_connections,
    })
}

/// Typed standalone-EMQX dispatcher used by every projected transport.
pub async fn dispatch_emqx_method(method: &str, args: &JsonValue) -> Result<JsonValue> {
    dispatch_emqx_method_on(&EmqxNativeTransport::production(), method, args).await
}

async fn dispatch_emqx_method_on(
    transport: &EmqxNativeTransport,
    method: &str,
    args: &JsonValue,
) -> Result<JsonValue> {
    let output = match method {
        "get_status" => {
            let _: GetStatusInput = typed_input(args)?;
            serde_json::to_value(query_status(transport).await?)?
        }
        "get_mcp_status" => {
            let _: GetMcpStatusInput = typed_input(args)?;
            serde_json::to_value(GetMcpStatusOutput {
                gateway_installed: false,
                gateway_enabled: false,
                gateway_version: None,
                topic_prefix: None,
                internal_transport_only: true,
                external_mcp_endpoint: "https://10.0.0.2:8090/mcp".to_string(),
            })?
        }
        "list_listeners" => {
            let _: ListListenersInput = typed_input(args)?;
            serde_json::to_value(query_listeners(transport).await?)?
        }
        "list_hooks" => {
            let _: ListHooksInput = typed_input(args)?;
            serde_json::to_value(query_hooks(transport).await?)?
        }
        "get_hook_status" => {
            let input: GetHookStatusInput = typed_input(args)?;
            let server = query_hooks(transport)
                .await?
                .exhook_servers
                .into_iter()
                .find(|server| server.name == input.server_name);
            serde_json::to_value(GetHookStatusOutput {
                found: server.is_some(),
                server,
            })?
        }
        "configure_hooks" => {
            let input: ConfigureHooksInput = typed_input(args)?;
            serde_json::to_value(configure_hooks(transport, input).await?)?
        }
        "start" => {
            let _: StartInput = typed_input(args)?;
            let before = runit_status(transport).await?;
            let message = if before.running() {
                "EMQX was already running".to_string()
            } else {
                runit_lifecycle(transport, "Start").await?
            };
            let after = runit_status(transport).await?;
            let broker = query_status(transport)
                .await
                .context("EMQX Start was accepted but broker health readback failed")?;
            if !broker.running {
                anyhow::bail!("EMQX Start was accepted but broker did not report running");
            }
            serde_json::to_value(StartOutput {
                started: after.running(),
                pid: after.main_pid,
                uptime_seconds: after.uptime_seconds(),
                node_name: broker.node_name,
                message,
            })?
        }
        "stop" => {
            let _: StopInput = typed_input(args)?;
            let before = runit_status(transport).await?;
            let message = if before.running() {
                runit_lifecycle(transport, "Stop").await?
            } else {
                "EMQX was already stopped".to_string()
            };
            let after = runit_status(transport).await?;
            serde_json::to_value(StopOutput {
                stopped: !after.running(),
                was_running: before.running(),
                message,
            })?
        }
        "restart" => {
            let _: RestartInput = typed_input(args)?;
            let before = runit_status(transport).await?;
            let message = runit_lifecycle(transport, "Restart").await?;
            let after = runit_status(transport).await?;
            let broker = query_status(transport)
                .await
                .context("EMQX Restart was accepted but broker health readback failed")?;
            if !broker.running {
                anyhow::bail!("EMQX Restart was accepted but broker did not report running");
            }
            serde_json::to_value(RestartOutput {
                restarted: after.running(),
                pid: after.main_pid,
                uptime_seconds: after.uptime_seconds(),
                node_name: broker.node_name,
                previous_uptime: before.uptime_seconds(),
                message,
            })?
        }
        "publish_wake" => {
            let input: PublishWakeInput = typed_input(args)?;
            serde_json::to_value(publish_wake(transport, input).await?)?
        }
        "publish_responder_wake" => {
            let input: PublishResponderWakeInput = typed_input(args)?;
            serde_json::to_value(publish_responder_wake(transport, input).await?)?
        }
        "kick_client" => {
            let input: KickClientInput = typed_input(args)?;
            serde_json::to_value(kick_client(transport, input).await?)?
        }
        "publish_toolsets" => {
            let input: PublishToolsetsInput = typed_input(args)?;
            serde_json::to_value(publish_toolsets(transport, input).await?)?
        }
        other => anyhow::bail!("unknown emqx method: {other}"),
    };
    Ok(output)
}

#[async_trait]
impl StatePlugin for EmqxPlugin {
    fn name(&self) -> &str {
        PLUGIN_NAME
    }

    fn version(&self) -> &str {
        PLUGIN_VERSION
    }

    fn schema(&self) -> Option<PluginSchema> {
        Some(emqx_schema().subsidiary(|capability| {
            matches!(
                capability,
                "cap.network.emqx.hooks.list@v1"
                    | "cap.network.emqx.hooks.status.get@v1"
                    | "cap.network.emqx.listeners.list@v1"
                    | "cap.network.emqx.mcp.status.get@v1"
                    | "cap.network.emqx.status.get@v1"
            )
        }))
    }

    async fn calculate_diff(&self, _current: &Value, _desired: &Value) -> Result<StateDiff> {
        Ok(StateDiff {
            plugin: PLUGIN_NAME.to_string(),
            actions: vec![],
            metadata: DiffMetadata {
                timestamp: chrono::Utc::now().timestamp(),
                current_hash: String::new(),
                desired_hash: String::new(),
            },
        })
    }

    async fn apply_state(&self, _diff: &StateDiff) -> Result<ApplyResult> {
        Ok(ApplyResult {
            success: true,
            changes_applied: vec![],
            errors: vec![],
            checkpoint: None,
        })
    }

    async fn verify_state(&self, desired: &Value) -> Result<bool> {
        let declared = simd_json::serde::to_owned_value(EmqxState::declared())?;
        Ok(&declared == desired)
    }

    async fn create_checkpoint(&self) -> Result<Checkpoint> {
        Ok(Checkpoint {
            id: format!("{PLUGIN_NAME}-checkpoint"),
            plugin: PLUGIN_NAME.to_string(),
            timestamp: chrono::Utc::now().timestamp(),
            state_snapshot: simd_json::serde::to_owned_value(EmqxState::declared())?,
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

fn add_method<I, O>(
    schema: &mut PluginSchema,
    name: &str,
    side_effect: SideEffect,
    idempotent: bool,
    capability: &str,
    subid: &str,
) where
    I: JsonSchema,
    O: JsonSchema,
{
    schema.methods.insert(
        name.to_string(),
        method_decl_from_schemars_with_output::<I, O>(
            name,
            side_effect,
            idempotent,
            capability,
            subid,
        ),
    );
    schema.capabilities.insert(
        capability.to_string(),
        CapabilityDecl {
            id: capability.to_string(),
            description: format!("Grants: {name}."),
        },
    );
}

pub(crate) fn emqx_schema() -> PluginSchema {
    let root = serde_json::to_value(schemars::schema_for!(EmqxState))
        .expect("EMQX state schema serializes");
    let mut schema = super::schemars_adapter::plugin_schema_from_json(
        PLUGIN_NAME,
        PLUGIN_VERSION,
        PLUGIN_DESCRIPTION,
        &root,
    );
    schema.category = PLUGIN_CATEGORY.to_string();
    schema.display_name = Some(PLUGIN_DISPLAY_NAME.to_string());
    let declared = simd_json::serde::to_owned_value(EmqxState::declared())
        .expect("declared EMQX state serializes");
    super::schemars_adapter::apply_state_defaults(&mut schema, &declared);
    schema.example = Some(declared);

    schema.signals.push(SignalDecl {
        name: BROKER_EVENT_SIGNAL.to_string(),
        payload: Some(
            simd_json::serde::to_owned_value(schemars::schema_for!(BrokerEvent))
                .expect("broker event schema serializes"),
        ),
        subid: BROKER_EVENT_SUBID.to_string(),
    });

    add_method::<GetStatusInput, GetStatusOutput>(
        &mut schema,
        "get_status",
        SideEffect::Read,
        true,
        "cap.network.emqx.status.get@v1",
        "obs.network.emqx.status.get@v2",
    );
    add_method::<GetMcpStatusInput, GetMcpStatusOutput>(
        &mut schema,
        "get_mcp_status",
        SideEffect::Read,
        true,
        "cap.network.emqx.mcp.status.get@v1",
        "obs.network.emqx.mcp.status.get@v1",
    );
    add_method::<ListListenersInput, ListListenersOutput>(
        &mut schema,
        "list_listeners",
        SideEffect::Read,
        true,
        "cap.network.emqx.listeners.list@v1",
        "obs.network.emqx.listeners.list@v1",
    );
    add_method::<ListHooksInput, ListHooksOutput>(
        &mut schema,
        "list_hooks",
        SideEffect::Read,
        true,
        "cap.network.emqx.hooks.list@v1",
        "obs.network.emqx.hooks.list@v1",
    );
    add_method::<GetHookStatusInput, GetHookStatusOutput>(
        &mut schema,
        "get_hook_status",
        SideEffect::Read,
        true,
        "cap.network.emqx.hooks.status.get@v1",
        "obs.network.emqx.hooks.status.get@v1",
    );
    add_method::<ConfigureHooksInput, ConfigureHooksOutput>(
        &mut schema,
        "configure_hooks",
        SideEffect::Mutation,
        true,
        "cap.network.emqx.hooks.configure@v1",
        "mut.network.emqx.hooks.configure@v1",
    );
    add_method::<StartInput, StartOutput>(
        &mut schema,
        "start",
        SideEffect::Mutation,
        true,
        "cap.network.emqx.lifecycle.start@v1",
        "mut.network.emqx.lifecycle.start@v1",
    );
    add_method::<StopInput, StopOutput>(
        &mut schema,
        "stop",
        SideEffect::Mutation,
        true,
        "cap.network.emqx.lifecycle.stop@v1",
        "mut.network.emqx.lifecycle.stop@v1",
    );
    add_method::<RestartInput, RestartOutput>(
        &mut schema,
        "restart",
        SideEffect::Mutation,
        false,
        "cap.network.emqx.lifecycle.restart@v1",
        "mut.network.emqx.lifecycle.restart@v1",
    );
    add_method::<PublishWakeInput, PublishWakeOutput>(
        &mut schema,
        "publish_wake",
        SideEffect::Mutation,
        true,
        "cap.network.emqx.wake.publish@v1",
        "mut.network.emqx.wake.publish@v1",
    );
    add_method::<KickClientInput, KickClientOutput>(
        &mut schema,
        "kick_client",
        SideEffect::Mutation,
        true,
        "cap.network.emqx.clients.kick@v1",
        "mut.network.emqx.clients.kick@v1",
    );
    add_method::<PublishToolsetsInput, PublishToolsetsOutput>(
        &mut schema,
        "publish_toolsets",
        SideEffect::Mutation,
        true,
        "cap.network.emqx.toolsets.publish@v1",
        "mut.network.emqx.toolsets.publish@v1",
    );

    schema
}

inventory::submit! {
    crate::default_registry::PluginReg::new(PLUGIN_NAME, |_ctx| std::sync::Arc::new(EmqxPlugin::new()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn schema_is_standalone_deterministic_and_complete() {
        let first = emqx_schema();
        let second = emqx_schema();
        assert_eq!(
            serde_json::to_value(&first).unwrap(),
            serde_json::to_value(&second).unwrap()
        );
        let expected = [
            "get_status",
            "get_mcp_status",
            "list_listeners",
            "list_hooks",
            "get_hook_status",
            "configure_hooks",
            "start",
            "stop",
            "restart",
            "publish_wake",
            "kick_client",
            "publish_toolsets",
        ];
        assert_eq!(first.methods.len(), expected.len());
        for method in expected {
            assert!(first.methods.contains_key(method), "missing {method}");
        }
        let encoded = serde_json::to_string(&first).unwrap().to_ascii_lowercase();
        assert!(!encoded.contains("netmaker"));
        assert!(!encoded.contains("broker.sock"));
        assert!(!encoded.contains("api.sock"));
        assert!(!encoded.contains("100.69.0.1"));
    }

    #[test]
    fn declared_endpoints_are_loopback_or_uds_and_mcp_gateway_is_absent() {
        let state = EmqxState::declared();
        assert!(
            state
                .listeners
                .iter()
                .all(|listener| local_endpoint(&listener.bind))
        );
        assert!(local_endpoint(&state.exhook.target));
        assert!(
            !local_endpoint("0.0.0.0:8083"),
            "wildcard binds are never declared"
        );
        assert!(
            !local_endpoint("129.80.64.127:8084"),
            "the decoy is not a listener host"
        );
        let wake = state
            .listeners
            .iter()
            .find(|l| l.id == "wss:wake")
            .expect("doorbell listener is declared");
        assert_eq!(
            (wake.r#type.as_str(), wake.bind.as_str()),
            ("wss", EMQX_MQTT_WSS_BIND)
        );
        assert!(!state.mcp_gateway_installed);
    }

    #[test]
    fn toolset_manifests_are_bounded_and_name_checked() {
        let set = |id: &str, tools: &[&str]| AnnouncedToolset {
            id: id.into(),
            title: id.into(),
            description: String::new(),
            tools: tools.iter().map(|tool| tool.to_string()).collect(),
        };
        let input = |sets| PublishToolsetsInput {
            view_id: "ab".repeat(32),
            sets,
        };
        let (payload, tools) =
            toolsets_payload(&input(vec![set("net", &["net__get_status", "net__set"])])).unwrap();
        assert_eq!(tools, 2);
        assert!(payload.contains("net__get_status"));
        for bad in [
            vec![set("net/#", &[])],
            vec![set("net", &["a b"])],
            vec![set("net", &[]), set("net", &[])],
        ] {
            assert!(toolsets_payload(&input(bad)).is_err());
        }
        let mut short = input(vec![]);
        short.view_id = "abc".into();
        assert!(toolsets_payload(&short).is_err());
    }

    #[test]
    fn wake_topics_are_derived_from_owner_keys_only() {
        let key = "ab".repeat(32);
        assert_eq!(wake_topic(&key).unwrap(), format!("opdbus/wake/{key}"));
        for bad in [
            "",
            "AB",
            &"ab".repeat(31),
            "opdbus/wake/#",
            &"zz".repeat(32),
        ] {
            assert!(wake_topic(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn hook_selection_rejects_partial_or_unknown_sets() {
        let partial = ConfigureHooksInput {
            server_name: EXHOOK_SERVER_NAME.to_string(),
            target: ExhookTarget::LoopbackMtls,
            enable: true,
            hooks: vec!["message.publish".to_string()],
        };
        assert!(validate_hook_selection(&partial).is_err());

        let exact = ConfigureHooksInput {
            server_name: EXHOOK_SERVER_NAME.to_string(),
            target: ExhookTarget::LoopbackMtls,
            enable: true,
            hooks: REGISTERED_HOOKS
                .iter()
                .map(|hook| (*hook).to_string())
                .collect(),
        };
        validate_hook_selection(&exact).expect("exact hook set");
    }

    #[tokio::test]
    async fn unknown_method_fails_without_fallback_echo() {
        let error = dispatch_emqx_method("not_a_method", &serde_json::json!({}))
            .await
            .expect_err("unknown method must fail");
        assert!(error.to_string().contains("unknown emqx method"));
    }

    #[test]
    fn lifecycle_inputs_cannot_select_a_service() {
        let schema = serde_json::to_value(schemars::schema_for!(StartInput)).unwrap();
        let encoded = schema.to_string();
        assert!(!encoded.contains("service_name"));
        assert!(!encoded.contains("service"));
    }

    #[test]
    fn secret_files_never_enter_declared_state() {
        let encoded = serde_json::to_string(&EmqxState::declared()).unwrap();
        assert!(!encoded.contains("password"));
        assert!(!encoded.contains("credential"));
        assert!(!encoded.contains(API_KEY_FILE));
        assert!(!encoded.contains(API_SECRET_FILE));
    }

    #[test]
    fn broker_event_signal_has_typed_metadata_payload_and_event_subid() {
        let schema = emqx_schema();
        let signal = schema
            .signals
            .iter()
            .find(|signal| signal.name == BROKER_EVENT_SIGNAL)
            .expect("broker event signal");
        assert_eq!(signal.subid, BROKER_EVENT_SUBID);
        let payload = signal.payload.as_ref().expect("typed payload");
        let payload_json = serde_json::to_value(payload).expect("payload JSON");
        let properties = payload_json.get("properties").expect("payload properties");
        for field in ["event_type", "client_ref", "topic_ref", "detail_ref"] {
            assert!(properties.get(field).is_some(), "missing {field}");
        }
        assert!(payload_json.get("required").is_some());
        assert!(
            !serde_json::to_string(&payload_json)
                .unwrap()
                .contains("payload")
        );
    }

    #[test]
    fn method_contracts_preserve_reads_writes_subids_and_idempotence() {
        let schema = emqx_schema();
        let expected = [
            (
                "get_status",
                SideEffect::Read,
                true,
                "obs.network.emqx.status.get@v2",
            ),
            (
                "get_mcp_status",
                SideEffect::Read,
                true,
                "obs.network.emqx.mcp.status.get@v1",
            ),
            (
                "list_listeners",
                SideEffect::Read,
                true,
                "obs.network.emqx.listeners.list@v1",
            ),
            (
                "list_hooks",
                SideEffect::Read,
                true,
                "obs.network.emqx.hooks.list@v1",
            ),
            (
                "get_hook_status",
                SideEffect::Read,
                true,
                "obs.network.emqx.hooks.status.get@v1",
            ),
            (
                "configure_hooks",
                SideEffect::Mutation,
                true,
                "mut.network.emqx.hooks.configure@v1",
            ),
            (
                "start",
                SideEffect::Mutation,
                true,
                "mut.network.emqx.lifecycle.start@v1",
            ),
            (
                "stop",
                SideEffect::Mutation,
                true,
                "mut.network.emqx.lifecycle.stop@v1",
            ),
            (
                "restart",
                SideEffect::Mutation,
                false,
                "mut.network.emqx.lifecycle.restart@v1",
            ),
            (
                "publish_wake",
                SideEffect::Mutation,
                true,
                "mut.network.emqx.wake.publish@v1",
            ),
            (
                "kick_client",
                SideEffect::Mutation,
                true,
                "mut.network.emqx.clients.kick@v1",
            ),
            (
                "publish_toolsets",
                SideEffect::Mutation,
                true,
                "mut.network.emqx.toolsets.publish@v1",
            ),
        ];
        for (name, effect, idempotent, subid) in expected {
            let method = schema.methods.get(name).expect(name);
            assert_eq!(method.side_effect, effect, "{name} side effect");
            assert_eq!(method.idempotent, idempotent, "{name} idempotence");
            assert_eq!(method.subid, subid, "{name} subid");
        }
    }

    #[test]
    fn exhook_parser_accepts_only_the_pinned_authenticated_shape() {
        let value = json!({
            "name": "opdbus",
            "url": EXHOOK_TARGET,
            "enable": true,
            "ssl": {
                "enable": true,
                "verify": "verify_peer",
                "cacertfile": "/etc/emqx/certs/opdbus-ca.crt",
                "certfile": "/etc/emqx/certs/emqx-exhook-client.crt",
                "keyfile": "/etc/emqx/certs/emqx-exhook-client.key"
            },
            "node_status": [{"node": "emqx@127.0.0.1", "status": "connected"}],
            "hooks": [{"name": "message.publish", "params": {"topics": ["#"]}}]
        });
        let parsed = exhook_from_json(&value);
        assert!(parsed.is_local);
        assert!(parsed.transport_authenticated);
        assert_eq!(parsed.status, "connected");
        assert_eq!(parsed.hooks, vec!["message.publish"]);
    }

    #[test]
    fn exhook_parser_rejects_https_without_exact_mtls_material() {
        let value = json!({
            "name": "opdbus",
            "url": "https://127.0.0.1:9000",
            "enable": true,
            "ssl": {"enable": true},
            "node_status": [{"status": "connected"}],
            "hooks": []
        });
        let parsed = exhook_from_json(&value);
        assert!(parsed.is_local);
        assert!(!parsed.transport_authenticated);
    }

    #[test]
    fn malformed_inventory_fails_closed_instead_of_becoming_empty() {
        assert!(response_array(&json!({"message": "not an inventory"})).is_err());
        assert!(response_array(&json!(null)).is_err());
        let parsed = exhook_from_json(&json!({"name": "opdbus", "hooks": []}));
        assert_eq!(parsed.status, "unknown");
        assert!(!parsed.transport_authenticated);
    }
}

#[cfg(test)]
#[path = "emqx_native_tests.rs"]
mod native_tests;

// Source-owned Jev field context. Candidate classifications require review.
inventory::submit! {
    op_blob::field_context::PluginFieldContexts {
        plugin_id: "emqx",
        contract_sha256: "9fea7f2bbbe3864c3c2d269d0c0a22dc775a9cc790d79c7c5d53acfc2d32f6bb",
        annotations_json: r####"{
"group#4ef0ae34b71e8d2478193bdd5848d4b7215cc10a84a4750637f3eebf6f7d050d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4ef0ae34b71e8d2478193bdd5848d4b7215cc10a84a4750637f3eebf6f7d050d","st":[1,1000,3],"unstructured":"no","targets":["state#/fields/mcp_gateway_installed"]},
"group#d8adf753fa1a35ecec56fcacc3dfd2477ca5cc81a37a184cd85c9e70204264eb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"d8adf753fa1a35ecec56fcacc3dfd2477ca5cc81a37a184cd85c9e70204264eb","st":[57,810,3],"unstructured":"yes","targets":["method_result:list_listeners#/methods/list_listeners/returns/$defs/EmqxListener/properties/id"]},
"group#351f09ccc0fdf410a5ea1edba401348591355aba6a642eed825ea1d1c16d2c99":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[20,980],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"351f09ccc0fdf410a5ea1edba401348591355aba6a642eed825ea1d1c16d2c99","st":[66,510,3],"unstructured":"yes","targets":["method_result:list_listeners#/methods/list_listeners/returns/$defs/EmqxListener/properties/bind"]},
"group#adf351da385ab0055ff99062acf659eeaf3d598f8a35bbe1d536dc66bb0c968a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"adf351da385ab0055ff99062acf659eeaf3d598f8a35bbe1d536dc66bb0c968a","st":[1,940,3],"unstructured":"no","targets":["method_result:list_listeners#/methods/list_listeners/returns/$defs/EmqxListener/properties/running"]},
"group#ad332a8d202ecc976a1645535bdda3549653b7011c2b241d674df1b95fcb7d4a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"ad332a8d202ecc976a1645535bdda3549653b7011c2b241d674df1b95fcb7d4a","st":[8,850,3],"unstructured":"no","targets":["method_result:list_listeners#/methods/list_listeners/returns/$defs/EmqxListener/properties/current_connections"]},
"group#d05a1ff5567b9c170ce5fabc94ac7cf909945743b5482d0f80b068343d559ad2":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"d05a1ff5567b9c170ce5fabc94ac7cf909945743b5482d0f80b068343d559ad2","st":[8,900,3],"unstructured":"no","targets":["method_result:list_listeners#/methods/list_listeners/returns/$defs/EmqxListener/properties/max_connections"]},
"group#e627b8f8f21e8424ec8e76938adf0e6cb6ae99795907427d322c657762ab38c6":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e627b8f8f21e8424ec8e76938adf0e6cb6ae99795907427d322c657762ab38c6","st":[1,1000,3],"unstructured":"no","targets":["method_result:list_listeners#/methods/list_listeners/returns/$defs/EmqxListener/properties/is_loopback_or_uds"]},
"group#5b54755d1a79971dcab59b22f946db9eb916deb18c671c7d202396614e4cd624":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"infrastructure","ip":[20,980],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5b54755d1a79971dcab59b22f946db9eb916deb18c671c7d202396614e4cd624","st":[66,460,3],"unstructured":"yes","targets":["method_result:get_hook_status#/methods/get_hook_status/returns/$defs/EmqxExhookServer/properties/name","method_result:list_hooks#/methods/list_hooks/returns/$defs/EmqxExhookServer/properties/name"]},
"group#02cebbd33ccdd6c698ab0ecc9dd1f3f55232d9ed8432cb732c5a02333d11ec35":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"infrastructure","ip":[30,970],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"02cebbd33ccdd6c698ab0ecc9dd1f3f55232d9ed8432cb732c5a02333d11ec35","st":[71,960,1],"unstructured":"yes","targets":["method_result:get_hook_status#/methods/get_hook_status/returns/$defs/EmqxExhookServer/properties/url","method_result:list_hooks#/methods/list_hooks/returns/$defs/EmqxExhookServer/properties/url"]},
"group#9e3937edb4dcfa7d9f67952efb8c42024c0a9c50500a3efb1037b40a33bc0f21":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"9e3937edb4dcfa7d9f67952efb8c42024c0a9c50500a3efb1037b40a33bc0f21","st":[1,1000,3],"unstructured":"no","targets":["method_result:get_hook_status#/methods/get_hook_status/returns/$defs/EmqxExhookServer/properties/enable","method_result:list_hooks#/methods/list_hooks/returns/$defs/EmqxExhookServer/properties/enable"]},
"group#921844d47fba1082f65f32b10e7ebae4b7d3d93b4e5284b4cfe3bc1daae079f0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"921844d47fba1082f65f32b10e7ebae4b7d3d93b4e5284b4cfe3bc1daae079f0","st":[64,960,1],"unstructured":"yes","targets":["method_result:get_hook_status#/methods/get_hook_status/returns/$defs/EmqxExhookServer/properties/status","method_result:list_hooks#/methods/list_hooks/returns/$defs/EmqxExhookServer/properties/status"]},
"group#b77cacd15b58f37812e7e21275694161f9a13b9aed763cad665430cc10d01ddb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"infrastructure","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b77cacd15b58f37812e7e21275694161f9a13b9aed763cad665430cc10d01ddb","st":[3,1000,3],"unstructured":"yes","targets":["method_result:get_hook_status#/methods/get_hook_status/returns/$defs/EmqxExhookServer/properties/hooks","method_result:list_hooks#/methods/list_hooks/returns/$defs/EmqxExhookServer/properties/hooks"]},
"group#ea98869e8ed8c0f277f40b8c280305bec8ffd6566ce4ea96387428d7dbdb3c3c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ea98869e8ed8c0f277f40b8c280305bec8ffd6566ce4ea96387428d7dbdb3c3c","st":[1,1000,3],"unstructured":"no","targets":["method_result:get_hook_status#/methods/get_hook_status/returns/$defs/EmqxExhookServer/properties/is_local","method_result:list_hooks#/methods/list_hooks/returns/$defs/EmqxExhookServer/properties/is_local"]},
"group#492464a4efdf767f3d51174bde03270c86855d8a6e332672717a2c0e057d6dfe":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"identity_access","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"492464a4efdf767f3d51174bde03270c86855d8a6e332672717a2c0e057d6dfe","st":[1,1000,3],"unstructured":"no","targets":["method_result:get_hook_status#/methods/get_hook_status/returns/$defs/EmqxExhookServer/properties/transport_authenticated","method_result:list_hooks#/methods/list_hooks/returns/$defs/EmqxExhookServer/properties/transport_authenticated"]},
"group#935a880f7ca3a18d0af179d77329ba1101e5e2dc541bc07aa1d575eab535b527":{"direct_pii":"no","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"yes","review_required":true,"routing":{"confidence":760,"context":"identity_access","decisions":{"direct_pii":[840,2290],"linkable_pii":[840,2290],"restricted":[820,2430]},"ip":[30,980],"pii":[340,650]},"rubric":"field-context-v5-semantic-choice","secret":"yes","semantic_role":"credential","source_fingerprint":"935a880f7ca3a18d0af179d77329ba1101e5e2dc541bc07aa1d575eab535b527","st":[10,500,3],"unstructured":"yes","targets":["method_input:publish_wake#/methods/publish_wake/args/properties/owner_key"]},
"group#b07c1c402881d28842ebfefc142321318812e3d641a4b120f90f743bf76a178d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"workflow_operation","ip":[10,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b07c1c402881d28842ebfefc142321318812e3d641a4b120f90f743bf76a178d","st":[76,790,3],"unstructured":"no","targets":["method_input:publish_wake#/methods/publish_wake/args/properties/seq"]},
"group#8ebfdb054c164344cbd7a57ae1a820063144791d7386e74681a34b10df5dc5f0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"structural_metadata","ip":[20,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"8ebfdb054c164344cbd7a57ae1a820063144791d7386e74681a34b10df5dc5f0","st":[57,750,3],"unstructured":"unresolved","targets":["method_input:publish_toolsets#/methods/publish_toolsets/args/$defs/AnnouncedToolset/properties/id"]},
"group#62c27f80843831e5eb1027fa0dda3627586bb71c600b9b2d87d88fd8d7b44b00":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_49","chunk_sha256":"07fdc98461e6826746d660691193ccf06124a8bb4dadb2a3c45757c1def3f99e","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":210,"context":"arbitrary_content"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"62c27f80843831e5eb1027fa0dda3627586bb71c600b9b2d87d88fd8d7b44b00","st":[66,850,3],"unstructured":"yes","targets":["method_input:publish_toolsets#/methods/publish_toolsets/args/$defs/AnnouncedToolset/properties/title"]},
"group#734b198276bc137426d1b95e9a5ab7881a684a2831861ca396c2dd5b5ab316c0":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"arbitrary_content","ip":[60,940],"pii":[330,680]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"734b198276bc137426d1b95e9a5ab7881a684a2831861ca396c2dd5b5ab316c0","st":[14,960,1],"unstructured":"yes","targets":["method_input:publish_toolsets#/methods/publish_toolsets/args/$defs/AnnouncedToolset/properties/description"]},
"group#95664285b8a1a5f3091380874001507e3c099d6ff843501bed1462074d51c9b2":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"code_schema","ip":[40,960],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"95664285b8a1a5f3091380874001507e3c099d6ff843501bed1462074d51c9b2","st":[3,990,3],"unstructured":"yes","targets":["method_input:publish_toolsets#/methods/publish_toolsets/args/$defs/AnnouncedToolset/properties/tools"]},
"group#f4fdde7cbf7ed597910967123e19fd5e15d4fa5714d98775f9670abdf47b515f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"structural_metadata","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"f4fdde7cbf7ed597910967123e19fd5e15d4fa5714d98775f9670abdf47b515f","st":[26,990,3],"unstructured":"yes","targets":["method_input:publish_toolsets#/methods/publish_toolsets/args/properties/view_id"]},
"group#a89e79439c6388bc067c683715b370616f47b245b25d1ec4283f998da1a7574c":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_501fd17bf51db5d87b4098e1_structured-v2_455","chunk_sha256":"42c308f3fee94ae44c23a2c9ce2a16bcf70412c8227263147498d10d14266277","source_sha256":"315eab4d8dab69940b20f818f476416be8b990eb18233a0e761b3126a53da626","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_501fd17bf51db5d87b4098e1"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":620,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"a89e79439c6388bc067c683715b370616f47b245b25d1ec4283f998da1a7574c","st":[57,560,3],"unstructured":"yes","targets":["method_input:kick_client#/methods/kick_client/args/properties/client_id"]},
"group#75c558a6a519eb6f17d9fccd8575eaa3b91a42724da1466576ab4d0cb22693f7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"application_component","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"75c558a6a519eb6f17d9fccd8575eaa3b91a42724da1466576ab4d0cb22693f7","st":[71,900,3],"unstructured":"yes","targets":["state#/fields/api_base"]},
"group#8a618a5856a554e7ef1dc1953e74d69683bc64102fc38b2d6ee6afbb3108a62e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"application_component","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8a618a5856a554e7ef1dc1953e74d69683bc64102fc38b2d6ee6afbb3108a62e","st":[76,960,3],"unstructured":"yes","targets":["state#/fields/broker_version"]},
"group#77e7c01f44bd0fdfd6ae8300f6b69f10b58536f0a764f1617e0911d5e1fa11d3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"application_component","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"77e7c01f44bd0fdfd6ae8300f6b69f10b58536f0a764f1617e0911d5e1fa11d3","st":[22,980,3],"unstructured":"yes","targets":["state#/fields/config_dir"]},
"group#9f757c427904937f63f53b79a6712679f28ee8b4fe48745a0beefb53cc4ed804":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"infrastructure","ip":[10,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9f757c427904937f63f53b79a6712679f28ee8b4fe48745a0beefb53cc4ed804","st":[71,950,3],"unstructured":"yes","targets":["state#/fields/dashboard_url"]},
"group#047ca51b9d4d51a41234a458df05ef3e19b9e69a0055a14bd81c8aa75039cb1c":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"application_component","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"047ca51b9d4d51a41234a458df05ef3e19b9e69a0055a14bd81c8aa75039cb1c","st":[22,990,3],"unstructured":"yes","targets":["state#/fields/data_dir"]},
"group#d5bd295ecda4f863be8c091ce06fb4ecd3e32a4366edeea78869ac3e9a92fe74":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"application_component","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d5bd295ecda4f863be8c091ce06fb4ecd3e32a4366edeea78869ac3e9a92fe74","st":[65,980,3],"unstructured":"yes","targets":["state#/fields/exhook"]},
"group#4a6aa5d47b884259aa180eb80603343df7b37ef672f656a073ea7e5f3d570d31":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"application_component","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"4a6aa5d47b884259aa180eb80603343df7b37ef672f656a073ea7e5f3d570d31","st":[70,400,3],"unstructured":"yes","targets":["state#/fields/exhook/field_type/object/proto"]},
"group#55c37994ae9d104aeab938275148063700facd26d37719734802f3f8735bb2f7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"application_component","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"55c37994ae9d104aeab938275148063700facd26d37719734802f3f8735bb2f7","st":[3,1000,3],"unstructured":"yes","targets":["state#/fields/exhook/field_type/object/registered_hooks"]},
"group#9e1121a8b26d0a295f768a4a3d3892258b4d7fc9b8826e405a01c46b3704f899":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"application_component","ip":[20,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9e1121a8b26d0a295f768a4a3d3892258b4d7fc9b8826e405a01c46b3704f899","st":[66,670,3],"unstructured":"yes","targets":["state#/fields/exhook/field_type/object/registered_hooks/field_type/array"]},
"group#9bd6c3d187f847e38840e6cf3eca43e3e7da68c73ed290c4494378419f110c4c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"application_component","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9bd6c3d187f847e38840e6cf3eca43e3e7da68c73ed290c4494378419f110c4c","st":[66,230,3],"unstructured":"yes","targets":["state#/fields/exhook/field_type/object/server_name"]},
"group#544217f08090d5afa33ba604a18c616038699a89e5626ce472681babccf5ad7a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"application_component","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"544217f08090d5afa33ba604a18c616038699a89e5626ce472681babccf5ad7a","st":[66,530,3],"unstructured":"yes","targets":["state#/fields/exhook/field_type/object/service"]},
"group#b4b80933961738a394436cb956ade9e8fd4662d6369d4d498b61d3f67125b5ee":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"application_component","ip":[20,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b4b80933961738a394436cb956ade9e8fd4662d6369d4d498b61d3f67125b5ee","st":[70,500,3],"unstructured":"yes","targets":["state#/fields/exhook/field_type/object/target"]},
"group#2c619ceb40cd5d5277091e1983adf03ee6e64bd02d51b1615ad66305f2ac9a56":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"application_component","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"2c619ceb40cd5d5277091e1983adf03ee6e64bd02d51b1615ad66305f2ac9a56","st":[66,420,3],"unstructured":"yes","targets":["state#/fields/exhook/field_type/object/transport"]},
"group#5a3545c1d06ed4b408d6427d2ec62ebf5df8d71be8705c7517eb19cef60a9351":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"application_component","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5a3545c1d06ed4b408d6427d2ec62ebf5df8d71be8705c7517eb19cef60a9351","st":[3,980,3],"unstructured":"yes","targets":["state#/fields/listeners"]},
"group#a811f359d2927979398269fbfb0b1bb6adc6f33d511085988ef0cbeaa1ace33f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"structural_metadata","ip":[10,990],"pii":[160,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a811f359d2927979398269fbfb0b1bb6adc6f33d511085988ef0cbeaa1ace33f","st":[65,960,3],"unstructured":"yes","targets":["state#/fields/listeners/field_type/array"]},
"group#46cc375151b2a04fbf3a0db0299fb6ec5ad5ba0a46419e5292d0c65799376fe5":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"46cc375151b2a04fbf3a0db0299fb6ec5ad5ba0a46419e5292d0c65799376fe5","st":[70,330,3],"unstructured":"yes","targets":["state#/fields/listeners/field_type/array/object/bind"]},
"group#50da6f7ad46395e827c07c19af5e3e51637c927ef084597e1557e66b099673fd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"50da6f7ad46395e827c07c19af5e3e51637c927ef084597e1557e66b099673fd","st":[57,660,3],"unstructured":"yes","targets":["state#/fields/listeners/field_type/array/object/id"]},
"group#b915e3ab276183f491f2a32938d8a10cc17873e791e9fe3f83a4a2fcf3f46818":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b915e3ab276183f491f2a32938d8a10cc17873e791e9fe3f83a4a2fcf3f46818","st":[19,780,3],"unstructured":"yes","targets":["state#/fields/listeners/field_type/array/object/type"]},
"group#43c7c8e7bd53b7b0d271f8affba0cd598d2ea6fc0578e10525d6631922ba74cd":{"direct_pii":"unresolved","domain":"observability","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"application_component","ip":[10,1000],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"43c7c8e7bd53b7b0d271f8affba0cd598d2ea6fc0578e10525d6631922ba74cd","st":[22,990,3],"unstructured":"yes","targets":["state#/fields/log_dir"]},
"group#74a6fa262873738941298fd94305ee4bb45ffa8ab6207a2e5ff51327383083d7":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"application_component","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"74a6fa262873738941298fd94305ee4bb45ffa8ab6207a2e5ff51327383083d7","st":[76,1000,3],"unstructured":"yes","targets":["state#/fields/plugin_version"]},
"group#c726281911c644204fa32ae0ae8b4927c4659fe3dfd98bffabd5ceb9717c25c1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"application_component","ip":[20,980],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c726281911c644204fa32ae0ae8b4927c4659fe3dfd98bffabd5ceb9717c25c1","st":[66,310,3],"unstructured":"yes","targets":["state#/fields/service_name"]},
"group#21f21dec9d8aca9714e4f2cbfbfb593fb2cc0062f6ec1ff77a9f49945fd146a8":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"application_component","ip":[20,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"21f21dec9d8aca9714e4f2cbfbfb593fb2cc0062f6ec1ff77a9f49945fd146a8","st":[66,740,3],"unstructured":"yes","targets":["state#/fields/software"]},
"group#fa3dff580d45c614cea9abaa28ed6b16f270ca8a23fd54c853bbf682d86faeca":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"code_schema","ip":[30,980],"pii":[170,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fa3dff580d45c614cea9abaa28ed6b16f270ca8a23fd54c853bbf682d86faeca","st":[65,1000,2],"unstructured":"yes","targets":["method_input:configure_hooks#/methods/configure_hooks/args"]},
"group#28fcdc43da35bf984c43353c0a161bc2c5ec7e4119806a9346d3d380af2e376b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"code_schema","ip":[30,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"28fcdc43da35bf984c43353c0a161bc2c5ec7e4119806a9346d3d380af2e376b","st":[58,840,3],"unstructured":"yes","targets":["method_input:configure_hooks#/methods/configure_hooks/args/$defs/ExhookTarget"]},
"group#b1cf61ffed0ae3dc2044ed3af0c3347c99b417fa6904f03d728e4fbc1ce9e2fb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"code_schema","ip":[20,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b1cf61ffed0ae3dc2044ed3af0c3347c99b417fa6904f03d728e4fbc1ce9e2fb","st":[58,1000,2],"unstructured":"yes","targets":["method_input:configure_hooks#/methods/configure_hooks/args/$defs/ExhookTarget/oneOf/0"]},
"group#f91fffe1fbbdfcb24c1addbb3010ce34977e8afdd230059b397b312726d710e3":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_12dd515a3c8580167b322aff_structured-v3_2","chunk_sha256":"9ddde483c6303dceea812adf3e05579fff91d2430b50c6d4aead581d9ecc9d48","source_sha256":"7dd6adfa9f076fe3038a42160de1b0d8cee247823ca67ead2706acbff29dc490","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/cm/cm-7.md","version_id":"ver_12dd515a3c8580167b322aff"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":600,"context":"application_component"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"f91fffe1fbbdfcb24c1addbb3010ce34977e8afdd230059b397b312726d710e3","st":[1,1000,3],"unstructured":"no","targets":["method_input:configure_hooks#/methods/configure_hooks/args/properties/enable"]},
"group#1cb70f6b07612e0f9af5468d1777889d8ea12b659ad3e057c42ce7c2bf5800ab":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"application_component","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1cb70f6b07612e0f9af5468d1777889d8ea12b659ad3e057c42ce7c2bf5800ab","st":[3,1000,3],"unstructured":"yes","targets":["method_input:configure_hooks#/methods/configure_hooks/args/properties/hooks"]},
"group#a3962064c6e9eaad0faa8d15b8057065dae1b8b2d6c8f7d77fb41c95b99dd394":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"application_component","ip":[20,980],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a3962064c6e9eaad0faa8d15b8057065dae1b8b2d6c8f7d77fb41c95b99dd394","st":[66,720,3],"unstructured":"yes","targets":["method_input:configure_hooks#/methods/configure_hooks/args/properties/hooks/items"]},
"group#80a2422e1a4a5a76a2e7f54b25bb226c4d64ce649da74807d4210866d4eb9aae":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"application_component","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"80a2422e1a4a5a76a2e7f54b25bb226c4d64ce649da74807d4210866d4eb9aae","st":[57,250,3],"unstructured":"yes","targets":["method_input:configure_hooks#/methods/configure_hooks/args/properties/server_name"]},
"group#567e9c4e53cfa0c8ccf1255ebb79bad731dee72e8ac7eaa7a0cdf093e0f6a1b2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"application_component","ip":[30,970],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"567e9c4e53cfa0c8ccf1255ebb79bad731dee72e8ac7eaa7a0cdf093e0f6a1b2","st":[59,940,3],"unstructured":"yes","targets":["method_input:configure_hooks#/methods/configure_hooks/args/properties/target"]},
"group#6c60a7da8ca46c0d4194494c36d17b567ab499e7369c72ff07069a3a3ec191dd":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"code_schema","ip":[20,980],"pii":[130,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6c60a7da8ca46c0d4194494c36d17b567ab499e7369c72ff07069a3a3ec191dd","st":[65,1000,2],"unstructured":"yes","targets":["method_result:configure_hooks#/methods/configure_hooks/returns"]},
"group#f2b1a960fc1c4edcf5c9dd3c6b326c16347080b350a7f699179caf83980f5e02":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"application_component","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"f2b1a960fc1c4edcf5c9dd3c6b326c16347080b350a7f699179caf83980f5e02","st":[1,1000,3],"unstructured":"no","targets":["method_result:configure_hooks#/methods/configure_hooks/returns/properties/configured"]},
"group#a520c1e364f9f0a410296259a7ad28fd37528f63fc23678e19367da9bfae1007":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"application_component","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a520c1e364f9f0a410296259a7ad28fd37528f63fc23678e19367da9bfae1007","st":[1,1000,3],"unstructured":"no","targets":["method_result:configure_hooks#/methods/configure_hooks/returns/properties/is_local"]},
"group#2a9f77c0f2c11415fa039fe78b8f985951476bad609f41a1171336a3478a48dd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":280,"context":"application_component","ip":[20,980],"pii":[190,810]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"2a9f77c0f2c11415fa039fe78b8f985951476bad609f41a1171336a3478a48dd","st":[66,670,3],"unstructured":"yes","targets":["method_result:configure_hooks#/methods/configure_hooks/returns/properties/message"]},
"group#d16095969a5c45702c640f9fc21812e681335de47fc54235aa57e557bf2427f6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"application_component","ip":[20,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d16095969a5c45702c640f9fc21812e681335de47fc54235aa57e557bf2427f6","st":[57,650,3],"unstructured":"yes","targets":["method_result:configure_hooks#/methods/configure_hooks/returns/properties/server_name"]},
"group#998c661949b993979aacbff7edd278410864ae08d8fe762f96640cda3c7a5b13":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"code_schema","ip":[20,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"998c661949b993979aacbff7edd278410864ae08d8fe762f96640cda3c7a5b13","st":[65,1000,2],"unstructured":"yes","targets":["method_input:get_hook_status#/methods/get_hook_status/args"]},
"group#5339156c42443ce4b6ecdf6f4e89187bd8210489dc07733201721087a97d6cc6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"application_component","ip":[20,980],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5339156c42443ce4b6ecdf6f4e89187bd8210489dc07733201721087a97d6cc6","st":[57,720,3],"unstructured":"yes","targets":["method_input:get_hook_status#/methods/get_hook_status/args/properties/server_name"]},
"group#7847940b0abb99af86731d4364c634671950e8574bbb9d8516fc7743ad1e045a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"code_schema","ip":[20,980],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7847940b0abb99af86731d4364c634671950e8574bbb9d8516fc7743ad1e045a","st":[65,1000,2],"unstructured":"yes","targets":["method_result:get_hook_status#/methods/get_hook_status/returns"]},
"group#a594a75429e7c806b2542809f5045a592a4460479843a89137918a06540e9131":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"code_schema","ip":[30,980],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a594a75429e7c806b2542809f5045a592a4460479843a89137918a06540e9131","st":[65,830,3],"unstructured":"yes","targets":["method_result:get_hook_status#/methods/get_hook_status/returns/$defs/EmqxExhookServer","method_result:list_hooks#/methods/list_hooks/returns/$defs/EmqxExhookServer"]},
"group#009ccf5c8e70365ec376fe42747abb145a020fda4c6cb12f269e04ee1729215d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"structural_metadata","ip":[30,970],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"009ccf5c8e70365ec376fe42747abb145a020fda4c6cb12f269e04ee1729215d","st":[66,690,3],"unstructured":"yes","targets":["method_result:get_hook_status#/methods/get_hook_status/returns/$defs/EmqxExhookServer/properties/hooks/items","method_result:list_hooks#/methods/list_hooks/returns/$defs/EmqxExhookServer/properties/hooks/items"]},
"group#0ea4781ca88d3e056d59d2641774717bb021471c0755ce43cc1402d57205c194":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"application_component","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"0ea4781ca88d3e056d59d2641774717bb021471c0755ce43cc1402d57205c194","st":[1,1000,3],"unstructured":"no","targets":["method_result:get_hook_status#/methods/get_hook_status/returns/properties/found"]},
"group#6c7b2b40c7f313987b36dd6e3a6f2ad00a7f61eacbf1a3f64b7f9b68b3af614d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"application_component","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6c7b2b40c7f313987b36dd6e3a6f2ad00a7f61eacbf1a3f64b7f9b68b3af614d","st":[65,800,3],"unstructured":"unresolved","targets":["method_result:get_hook_status#/methods/get_hook_status/returns/properties/server"]},
"group#05c013f1186373f709df68ac57ff2a6d77e3ebe61330e358b2bfd387c9087aad":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"code_schema","ip":[20,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"05c013f1186373f709df68ac57ff2a6d77e3ebe61330e358b2bfd387c9087aad","st":[59,1000,2],"unstructured":"yes","targets":["method_result:get_hook_status#/methods/get_hook_status/returns/properties/server/anyOf/0"]},
"group#d9be382d239d775510cd153576d99f858f2c3a8639f54e3d5b2c376afe5e58c9":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"structural_metadata","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d9be382d239d775510cd153576d99f858f2c3a8639f54e3d5b2c376afe5e58c9","st":[40,1000,2],"unstructured":"no","targets":["method_result:get_hook_status#/methods/get_hook_status/returns/properties/server/anyOf/1"]},
"group#e57e5b9e869d234ce1e3c244671152cea761242927476c08edcfbf834e257aec":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"code_schema","ip":[20,980],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e57e5b9e869d234ce1e3c244671152cea761242927476c08edcfbf834e257aec","st":[65,1000,2],"unstructured":"yes","targets":["method_input:get_mcp_status#/methods/get_mcp_status/args"]},
"group#c2ab758414cf5236f2c52a0f44fcb94bb46f542f46d41abbcefc72939554b2f1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":260,"context":"code_schema","ip":[20,980],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c2ab758414cf5236f2c52a0f44fcb94bb46f542f46d41abbcefc72939554b2f1","st":[65,1000,2],"unstructured":"yes","targets":["method_result:get_mcp_status#/methods/get_mcp_status/returns"]},
"group#3fc229de768d8a30df3484312dc709a116d2fd13106cd3faa2cc2df87a4a86ce":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"application_component","ip":[20,980],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"3fc229de768d8a30df3484312dc709a116d2fd13106cd3faa2cc2df87a4a86ce","st":[71,890,3],"unstructured":"yes","targets":["method_result:get_mcp_status#/methods/get_mcp_status/returns/properties/external_mcp_endpoint"]},
"group#30d313216bccbf71ab529a6c07f3002ea200f6f8c3596ad2be0f0c0d3ec60e66":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"application_component","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"30d313216bccbf71ab529a6c07f3002ea200f6f8c3596ad2be0f0c0d3ec60e66","st":[1,1000,3],"unstructured":"no","targets":["method_result:get_mcp_status#/methods/get_mcp_status/returns/properties/gateway_enabled"]},
"group#527a30352880531581370a4e7d21b5b10892ad177970ad2e8434c1199eb07977":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"application_component","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"527a30352880531581370a4e7d21b5b10892ad177970ad2e8434c1199eb07977","st":[1,990,3],"unstructured":"no","targets":["method_result:get_mcp_status#/methods/get_mcp_status/returns/properties/gateway_installed"]},
"group#99294e1106dc8f38857e86f55f1251f4fd1cacc36d6f1d9f976942d8f5e0e264":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"application_component","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"99294e1106dc8f38857e86f55f1251f4fd1cacc36d6f1d9f976942d8f5e0e264","st":[76,1000,3],"unstructured":"yes","targets":["method_result:get_mcp_status#/methods/get_mcp_status/returns/properties/gateway_version"]},
"group#5b12b339fd966a4a3bb932712179142717ea13c6c2c880a130b6af75aa0f261e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"application_component","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"5b12b339fd966a4a3bb932712179142717ea13c6c2c880a130b6af75aa0f261e","st":[1,1000,3],"unstructured":"no","targets":["method_result:get_mcp_status#/methods/get_mcp_status/returns/properties/internal_transport_only"]},
"group#890c294c96b324803a9d055d563c068a56ee9116a7f2871d06d9bac5beb9b30f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"application_component","ip":[30,970],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"890c294c96b324803a9d055d563c068a56ee9116a7f2871d06d9bac5beb9b30f","st":[66,590,3],"unstructured":"yes","targets":["method_result:get_mcp_status#/methods/get_mcp_status/returns/properties/topic_prefix"]},
"group#9fc28942a87ac83510eb43bcfd92d115c7904613e3b25fe5c7a050af4abfd40e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"structural_metadata","ip":[0,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9fc28942a87ac83510eb43bcfd92d115c7904613e3b25fe5c7a050af4abfd40e","st":[65,1000,2],"unstructured":"yes","targets":["method_input:get_status#/methods/get_status/args"]},
"group#1e7e11b40354c20f3b43088a21d7ad1abf4e05e22ca902e0e1314c48d86a063f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"infrastructure","ip":[10,990],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1e7e11b40354c20f3b43088a21d7ad1abf4e05e22ca902e0e1314c48d86a063f","st":[65,1000,2],"unstructured":"yes","targets":["method_result:get_status#/methods/get_status/returns"]},
"group#1daaa6c44cef0a3eb1d4310c45ef964e2108b2f44c032e37d51afdc4747d1c26":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"1daaa6c44cef0a3eb1d4310c45ef964e2108b2f44c032e37d51afdc4747d1c26","st":[64,990,3],"unstructured":"yes","targets":["method_result:get_status#/methods/get_status/returns/properties/cluster_status"]},
"group#bc907a3fab9e7ba9278c3ec4389942260765bbf1e603332b5e21efa039cfb3e7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"application_component","ip":[20,980],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"bc907a3fab9e7ba9278c3ec4389942260765bbf1e603332b5e21efa039cfb3e7","st":[22,980,3],"unstructured":"yes","targets":["method_result:get_status#/methods/get_status/returns/properties/config_dir"]},
"group#2691de12a30df8a23fea275df6fb94116e4da5b58743cda4882e6aa46da17561":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"2691de12a30df8a23fea275df6fb94116e4da5b58743cda4882e6aa46da17561","st":[8,810,3],"unstructured":"no","targets":["method_result:get_status#/methods/get_status/returns/properties/connections_current"]},
"group#e5c104d35e3fdd283ea1fc79a6a2a5275e0e631d5b5cfe4ebd05d6f665757716":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"application_component","ip":[20,990],"pii":[220,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"e5c104d35e3fdd283ea1fc79a6a2a5275e0e631d5b5cfe4ebd05d6f665757716","st":[22,980,3],"unstructured":"yes","targets":["method_result:get_status#/methods/get_status/returns/properties/data_dir"]},
"group#626079ea11fc2819b4d5f7ba76cc630637c716d16b921d54dfc4e38b692d5f04":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"626079ea11fc2819b4d5f7ba76cc630637c716d16b921d54dfc4e38b692d5f04","st":[8,920,3],"unstructured":"no","targets":["method_result:get_status#/methods/get_status/returns/properties/listeners_active"]},
"group#ea5a54c473794872474c125f7c2bc61cd38998879546b0a137799305ef488e3e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"infrastructure","ip":[10,990],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"ea5a54c473794872474c125f7c2bc61cd38998879546b0a137799305ef488e3e","st":[57,590,3],"unstructured":"yes","targets":["method_result:get_status#/methods/get_status/returns/properties/node_name"]},
"group#fb6317adb7a5f608df850a7bf4c158b095391eb7df544bb1303547a39e2bb4f5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fb6317adb7a5f608df850a7bf4c158b095391eb7df544bb1303547a39e2bb4f5","st":[30,640,3],"unstructured":"no","targets":["method_result:get_status#/methods/get_status/returns/properties/pid"]},
"group#175575483064f46f4e514b62ecf0ddc055ddfa69a590213e1dbce6b787405c36":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"175575483064f46f4e514b62ecf0ddc055ddfa69a590213e1dbce6b787405c36","st":[1,990,3],"unstructured":"no","targets":["method_result:get_status#/methods/get_status/returns/properties/running"]},
"group#c1cd3986462b44cccd06ed6626f8eaca0726d0c973c5dbd17e9fe0464f7a52d0":{"direct_pii":"unresolved","domain":"observability","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c1cd3986462b44cccd06ed6626f8eaca0726d0c973c5dbd17e9fe0464f7a52d0","st":[17,960,3],"unstructured":"no","targets":["method_result:get_status#/methods/get_status/returns/properties/uptime_seconds"]},
"group#b1a51481dab40500ce95b786d30eee80300fc49752e2d28be283d6211daafb58":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"application_component","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b1a51481dab40500ce95b786d30eee80300fc49752e2d28be283d6211daafb58","st":[76,960,1],"unstructured":"yes","targets":["method_result:get_status#/methods/get_status/returns/properties/version"]},
"group#b38428b7a703d85c95164a9112ed7099c90123294d49bc3fb9e0488f8cbfbbf8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"code_schema","ip":[10,990],"pii":[240,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b38428b7a703d85c95164a9112ed7099c90123294d49bc3fb9e0488f8cbfbbf8","st":[65,1000,2],"unstructured":"yes","targets":["method_input:kick_client#/methods/kick_client/args"]},
"group#5b765f4984163939e2645b47216ea29b910d702a79349de53c7b980a7b3a45e3":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"code_schema","ip":[20,990],"pii":[140,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5b765f4984163939e2645b47216ea29b910d702a79349de53c7b980a7b3a45e3","st":[58,1000,2],"unstructured":"no","targets":["method_input:kick_client#/methods/kick_client/args/additionalProperties"]},
"group#b9f4c9351fc1daa7659d7f8c177f30527628118da92a1b89424649ce95b09f28":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"infrastructure","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b9f4c9351fc1daa7659d7f8c177f30527628118da92a1b89424649ce95b09f28","st":[65,1000,2],"unstructured":"yes","targets":["method_result:kick_client#/methods/kick_client/returns"]},
"group#47b77ee76bd1dd390ba4bcdccf5789921d41da22bc2e223e925edc967544c8ad":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"workflow_operation","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"47b77ee76bd1dd390ba4bcdccf5789921d41da22bc2e223e925edc967544c8ad","st":[1,1000,3],"unstructured":"no","targets":["method_result:kick_client#/methods/kick_client/returns/properties/kicked"]},
"group#e52e647e1ceb0ebe2678ab3285569a4b08933cb11ed216f5090fa144de14a1a4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"infrastructure","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e52e647e1ceb0ebe2678ab3285569a4b08933cb11ed216f5090fa144de14a1a4","st":[1,1000,3],"unstructured":"no","targets":["method_result:kick_client#/methods/kick_client/returns/properties/was_connected"]},
"group#d7f9c25a956f4a23dcd6b2a3e231aba850f96d111d6a404d5ca33fcc0a42bb78":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"structural_metadata","ip":[20,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d7f9c25a956f4a23dcd6b2a3e231aba850f96d111d6a404d5ca33fcc0a42bb78","st":[65,1000,2],"unstructured":"yes","targets":["method_input:list_hooks#/methods/list_hooks/args"]},
"group#048296b0a5ebbaa5e45269be9463d1b6d271088b7dfc57ed43652aa529a6a1a6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":260,"context":"code_schema","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"048296b0a5ebbaa5e45269be9463d1b6d271088b7dfc57ed43652aa529a6a1a6","st":[65,1000,2],"unstructured":"yes","targets":["method_result:list_hooks#/methods/list_hooks/returns"]},
"group#8ad561269c81ef5b180e2608c94170122707f4298a233b7a6276c7c7c3bc6687":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"application_component","ip":[10,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8ad561269c81ef5b180e2608c94170122707f4298a233b7a6276c7c7c3bc6687","st":[3,1000,3],"unstructured":"yes","targets":["method_result:list_hooks#/methods/list_hooks/returns/properties/exhook_servers"]},
"group#55ccfce2efb246a404b4e8220348c8de843c404aa12e3317f386f46ba1336755":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"structural_metadata","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"55ccfce2efb246a404b4e8220348c8de843c404aa12e3317f386f46ba1336755","st":[59,1000,2],"unstructured":"yes","targets":["method_result:list_hooks#/methods/list_hooks/returns/properties/exhook_servers/items"]},
"group#d8201afb0d5a21243c3f6b90ad9579609794ddb99fed4b2ce37a2571e091b0b3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"application_component","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"d8201afb0d5a21243c3f6b90ad9579609794ddb99fed4b2ce37a2571e091b0b3","st":[8,970,3],"unstructured":"no","targets":["method_result:list_hooks#/methods/list_hooks/returns/properties/total_hooks"]},
"group#bde58e6f72005679135c4807b2eaf1c74927909ac6841a35153927fe4cd24fe3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"code_schema","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bde58e6f72005679135c4807b2eaf1c74927909ac6841a35153927fe4cd24fe3","st":[65,1000,2],"unstructured":"yes","targets":["method_input:list_listeners#/methods/list_listeners/args"]},
"group#9750780b3df25e3088de70736e98cf8150ba7481307239c9cb5963ea357f430e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"infrastructure","ip":[20,990],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9750780b3df25e3088de70736e98cf8150ba7481307239c9cb5963ea357f430e","st":[65,1000,2],"unstructured":"yes","targets":["method_result:list_listeners#/methods/list_listeners/returns"]},
"group#e4a481a8852e1073f12ee38626f1d4da81733257ad2c244cee8153c2948e952c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"code_schema","ip":[30,980],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e4a481a8852e1073f12ee38626f1d4da81733257ad2c244cee8153c2948e952c","st":[65,870,3],"unstructured":"unresolved","targets":["method_result:list_listeners#/methods/list_listeners/returns/$defs/EmqxListener"]},
"group#3ed5ff24a02e3b025ff61197158a9586c531ac4d1333eade13ea92e6844ac7d6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"infrastructure","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3ed5ff24a02e3b025ff61197158a9586c531ac4d1333eade13ea92e6844ac7d6","st":[19,820,3],"unstructured":"yes","targets":["method_result:list_listeners#/methods/list_listeners/returns/$defs/EmqxListener/properties/type"]},
"group#dafdbc9fa04b7ff41c316faaa7de67333ff52bd2c9974cf824faf5dbe53edacc":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dafdbc9fa04b7ff41c316faaa7de67333ff52bd2c9974cf824faf5dbe53edacc","st":[1,1000,3],"unstructured":"no","targets":["method_result:list_listeners#/methods/list_listeners/returns/properties/all_loopback_or_uds"]},
"group#8ac02da63365236b80fe1294b9dcf6d98fa6533e45f43278b6d9e5c0348bd32b":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[10,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8ac02da63365236b80fe1294b9dcf6d98fa6533e45f43278b6d9e5c0348bd32b","st":[3,960,3],"unstructured":"yes","targets":["method_result:list_listeners#/methods/list_listeners/returns/properties/listeners"]},
"group#83234b36cdf5a102926ce4776a33b2e69a64559d23666f815b359b0aea35a807":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"infrastructure","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"83234b36cdf5a102926ce4776a33b2e69a64559d23666f815b359b0aea35a807","st":[59,1000,2],"unstructured":"yes","targets":["method_result:list_listeners#/methods/list_listeners/returns/properties/listeners/items"]},
"group#f9eebc6a086480b8f8d84d3f863303124a8e1b79288c45c8af28046ea47dc9f4":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"f9eebc6a086480b8f8d84d3f863303124a8e1b79288c45c8af28046ea47dc9f4","st":[8,870,3],"unstructured":"no","targets":["method_result:list_listeners#/methods/list_listeners/returns/properties/total_connections"]},
"group#2c466fb16e41b1c6c1940e1bc275e5618bac5f599b20d123bb91c9ca1da19c2f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":200,"context":"code_schema","ip":[60,950],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2c466fb16e41b1c6c1940e1bc275e5618bac5f599b20d123bb91c9ca1da19c2f","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:publish_toolsets#/methods/publish_toolsets/args"]},
"group#88258a7cd54e7ed50ebeedb32ea91067d15184c3fc26df34f92c7f118be01b1b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"code_schema","ip":[50,950],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"88258a7cd54e7ed50ebeedb32ea91067d15184c3fc26df34f92c7f118be01b1b","st":[65,880,3],"unstructured":"unresolved","targets":["method_input:publish_toolsets#/methods/publish_toolsets/args/$defs/AnnouncedToolset"]},
"group#4d4fb4625da4d0635e2321eae59c3a6f0f229e51f5f34dc9a641bbae48d1a42e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"code_schema","ip":[30,970],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4d4fb4625da4d0635e2321eae59c3a6f0f229e51f5f34dc9a641bbae48d1a42e","st":[58,1000,2],"unstructured":"no","targets":["method_input:publish_toolsets#/methods/publish_toolsets/args/$defs/AnnouncedToolset/additionalProperties"]},
"group#4b459bea5edf66bb225274170bf3b09965c6eb295f2b46c97156da2e4d2c639b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"code_schema","ip":[50,950],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4b459bea5edf66bb225274170bf3b09965c6eb295f2b46c97156da2e4d2c639b","st":[66,800,3],"unstructured":"yes","targets":["method_input:publish_toolsets#/methods/publish_toolsets/args/$defs/AnnouncedToolset/properties/tools/items"]},
"group#f5fd06750a1a94990e4c902f2d78c42b39726da40ba3319b71d1c8c7600fd560":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"code_schema","ip":[30,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f5fd06750a1a94990e4c902f2d78c42b39726da40ba3319b71d1c8c7600fd560","st":[58,1000,2],"unstructured":"no","targets":["method_input:publish_toolsets#/methods/publish_toolsets/args/additionalProperties"]},
"group#605cd72009b9a3241a56a854882e8ba57e25155fd0adb614289802d609278408":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"code_schema","ip":[60,950],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"605cd72009b9a3241a56a854882e8ba57e25155fd0adb614289802d609278408","st":[3,980,3],"unstructured":"unresolved","targets":["method_input:publish_toolsets#/methods/publish_toolsets/args/properties/sets"]},
"group#3505f7e6285fa68d94f71e0452c2497583af6dc53b85332c9c008d9f4d18517d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"code_schema","ip":[50,950],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3505f7e6285fa68d94f71e0452c2497583af6dc53b85332c9c008d9f4d18517d","st":[59,1000,2],"unstructured":"unresolved","targets":["method_input:publish_toolsets#/methods/publish_toolsets/args/properties/sets/items"]},
"group#feb4804395a8aaf2d3390508c59e59fd3f230c8490fc6d89f5ae32a387d40e0d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"code_schema","ip":[40,970],"pii":[160,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"feb4804395a8aaf2d3390508c59e59fd3f230c8490fc6d89f5ae32a387d40e0d","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:publish_toolsets#/methods/publish_toolsets/returns"]},
"group#3dde6ccda00ea25dbe9e14c130696761e517c06e43a77e8ab2da130105ce2213":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"structural_metadata","ip":[10,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3dde6ccda00ea25dbe9e14c130696761e517c06e43a77e8ab2da130105ce2213","st":[24,580,3],"unstructured":"yes","targets":["method_result:publish_toolsets#/methods/publish_toolsets/returns/properties/message_id"]},
"group#338913922f4cabd86dfcc147238edd106e07f159efdd1416f9898a0dd72bad73":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"workflow_operation","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"338913922f4cabd86dfcc147238edd106e07f159efdd1416f9898a0dd72bad73","st":[1,1000,3],"unstructured":"no","targets":["method_result:publish_toolsets#/methods/publish_toolsets/returns/properties/published"]},
"group#6fadff2356b7e6ea75854aa518c903bbef496b759356d66a4a2245c9f66ca130":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":220,"context":"structural_metadata","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"6fadff2356b7e6ea75854aa518c903bbef496b759356d66a4a2245c9f66ca130","st":[8,930,3],"unstructured":"no","targets":["method_result:publish_toolsets#/methods/publish_toolsets/returns/properties/sets"]},
"group#444dc99c9f5e069f41c62eb46c87abd1b6bc992d93fe33cac8417b44fdad733b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":240,"context":"structural_metadata","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"444dc99c9f5e069f41c62eb46c87abd1b6bc992d93fe33cac8417b44fdad733b","st":[8,950,3],"unstructured":"no","targets":["method_result:publish_toolsets#/methods/publish_toolsets/returns/properties/tools"]},
"group#03af377b701ec160da37fb793b351fe63c6f0b10d0610f5506f91c1cbab14595":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":220,"context":"structural_metadata","ip":[20,980],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"03af377b701ec160da37fb793b351fe63c6f0b10d0610f5506f91c1cbab14595","st":[57,540,3],"unstructured":"yes","targets":["method_result:publish_toolsets#/methods/publish_toolsets/returns/properties/topic"]},
"group#3d7d04b17a5b5fb5190805f22461409af901a0517de27cc1abbe104e41bdb6bf":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"code_schema","ip":[90,920],"pii":[210,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3d7d04b17a5b5fb5190805f22461409af901a0517de27cc1abbe104e41bdb6bf","st":[65,1000,2],"unstructured":"yes","targets":["method_input:publish_wake#/methods/publish_wake/args"]},
"group#e77f6fab8ca0884f4d7d8b816aec04aba4549024e276abfa750e0ce6c27425df":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"code_schema","ip":[50,960],"pii":[230,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e77f6fab8ca0884f4d7d8b816aec04aba4549024e276abfa750e0ce6c27425df","st":[58,1000,2],"unstructured":"no","targets":["method_input:publish_wake#/methods/publish_wake/args/additionalProperties"]},
"group#64d73cf9e602423316efb91af44bf327697f6af573b578e7b5aa944c18a51611":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":240,"context":"structural_metadata","ip":[20,980],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"64d73cf9e602423316efb91af44bf327697f6af573b578e7b5aa944c18a51611","st":[65,1000,2],"unstructured":"yes","targets":["method_result:publish_wake#/methods/publish_wake/returns"]},
"group#f395dc5a32a43a841862f14de75abde0346f341754c650f4acb7b2dd59e863a1":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"structural_metadata","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"f395dc5a32a43a841862f14de75abde0346f341754c650f4acb7b2dd59e863a1","st":[24,660,3],"unstructured":"yes","targets":["method_result:publish_wake#/methods/publish_wake/returns/properties/message_id"]},
"group#330e7469b88111c75ea815f9afcb9c1279035212ecd054a6dcbab4c6426a14d9":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"workflow_operation","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"330e7469b88111c75ea815f9afcb9c1279035212ecd054a6dcbab4c6426a14d9","st":[1,1000,3],"unstructured":"no","targets":["method_result:publish_wake#/methods/publish_wake/returns/properties/published"]},
"group#dd4c3a98bebda7fd7ad52a5c39cd08756e5e4b1cdf48157d23193dff052b5baf":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":240,"context":"structural_metadata","ip":[20,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dd4c3a98bebda7fd7ad52a5c39cd08756e5e4b1cdf48157d23193dff052b5baf","st":[57,460,3],"unstructured":"yes","targets":["method_result:publish_wake#/methods/publish_wake/returns/properties/topic"]},
"group#f1d62012e34c1466d2c03835999a0a7f324d4e8ab76222304238be93f35931c4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f1d62012e34c1466d2c03835999a0a7f324d4e8ab76222304238be93f35931c4","st":[65,1000,2],"unstructured":"yes","targets":["method_input:restart#/methods/restart/args"]},
"group#afd8f426d7942ab2480994cab384f8113bcc9b9b15ddd3437320c1dfdba09392":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"infrastructure","ip":[10,990],"pii":[170,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"afd8f426d7942ab2480994cab384f8113bcc9b9b15ddd3437320c1dfdba09392","st":[65,1000,2],"unstructured":"yes","targets":["method_result:restart#/methods/restart/returns"]},
"group#3074eb9e95d08ebc9118aa6001adc4d8db37b7f9e337ae76d180a8400f60a6e6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"infrastructure","ip":[10,990],"pii":[210,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3074eb9e95d08ebc9118aa6001adc4d8db37b7f9e337ae76d180a8400f60a6e6","st":[66,780,3],"unstructured":"yes","targets":["method_result:restart#/methods/restart/returns/properties/message"]},
"group#43a6604eb830cc81d7b99fb93d87822be9308a1ed83e5dc8297ddcf2b4e76222":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"infrastructure","ip":[10,990],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"43a6604eb830cc81d7b99fb93d87822be9308a1ed83e5dc8297ddcf2b4e76222","st":[28,640,3],"unstructured":"yes","targets":["method_result:restart#/methods/restart/returns/properties/node_name"]},
"group#8778959a503511def1ea4f84b117cc8851054191b5099c6012597e6f9e8a97ce":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8778959a503511def1ea4f84b117cc8851054191b5099c6012597e6f9e8a97ce","st":[57,560,3],"unstructured":"no","targets":["method_result:restart#/methods/restart/returns/properties/pid"]},
"group#fa6750e0d2507dc9f2d5c28bd80896ad2f0e281c345050574188534c6384908d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"infrastructure","ip":[0,1000],"pii":[30,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fa6750e0d2507dc9f2d5c28bd80896ad2f0e281c345050574188534c6384908d","st":[17,750,3],"unstructured":"no","targets":["method_result:restart#/methods/restart/returns/properties/previous_uptime"]},
"group#ef6cd8a5042c3a767272f5d4a27ad0b75449926a7e8ccb673190ac56dc07c8cb":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"infrastructure","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"ef6cd8a5042c3a767272f5d4a27ad0b75449926a7e8ccb673190ac56dc07c8cb","st":[1,1000,3],"unstructured":"no","targets":["method_result:restart#/methods/restart/returns/properties/restarted"]},
"group#8bb1e8783d247cbbb6242a3c541794f83731a09c06e020e1f05698167ef3d7ea":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8bb1e8783d247cbbb6242a3c541794f83731a09c06e020e1f05698167ef3d7ea","st":[17,950,3],"unstructured":"no","targets":["method_result:restart#/methods/restart/returns/properties/uptime_seconds"]},
"group#dd6185d7ff76004d2e3e9ea36d686dc920d4845b29ec1cabd6fe729a319b3548":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"infrastructure","ip":[20,990],"pii":[120,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"dd6185d7ff76004d2e3e9ea36d686dc920d4845b29ec1cabd6fe729a319b3548","st":[65,1000,2],"unstructured":"yes","targets":["method_input:start#/methods/start/args"]},
"group#54dc7c229a7aa22700b36d4a30b3adfcb69fc2a211eac3104bdc0d51d6bfc482":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"infrastructure","ip":[10,990],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"54dc7c229a7aa22700b36d4a30b3adfcb69fc2a211eac3104bdc0d51d6bfc482","st":[65,1000,2],"unstructured":"yes","targets":["method_result:start#/methods/start/returns"]},
"group#5f97d01fc800d8bdcbf45f0620386693617544014344900f3ef5e9c6d3d84cf3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"infrastructure","ip":[10,990],"pii":[180,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5f97d01fc800d8bdcbf45f0620386693617544014344900f3ef5e9c6d3d84cf3","st":[66,740,3],"unstructured":"yes","targets":["method_result:start#/methods/start/returns/properties/message"]},
"group#12ae6e9d988dd7fbdba06b104bf4ea70bd3a251f667095c9398a2fd3a9a16216":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"12ae6e9d988dd7fbdba06b104bf4ea70bd3a251f667095c9398a2fd3a9a16216","st":[28,390,3],"unstructured":"yes","targets":["method_result:start#/methods/start/returns/properties/node_name"]},
"group#2586e49565955972070de1e9c1b717d4dbc2a454dd1eeffb4105cd6a1334d0a3":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"2586e49565955972070de1e9c1b717d4dbc2a454dd1eeffb4105cd6a1334d0a3","st":[57,630,3],"unstructured":"no","targets":["method_result:start#/methods/start/returns/properties/pid"]},
"group#a2792256e2bf1d7a4eef9525a126a0f1ab401e78e2a1180856b4135c3223b13b":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"a2792256e2bf1d7a4eef9525a126a0f1ab401e78e2a1180856b4135c3223b13b","st":[1,1000,3],"unstructured":"no","targets":["method_result:start#/methods/start/returns/properties/started"]},
"group#24a6373b49c96809706597ebe4b2b0059c9d971fb6bcb597ef26d26ad2260bdd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"24a6373b49c96809706597ebe4b2b0059c9d971fb6bcb597ef26d26ad2260bdd","st":[17,910,3],"unstructured":"no","targets":["method_result:start#/methods/start/returns/properties/uptime_seconds"]},
"group#f225b3099597956755bd3d8ef02b02ca79803dffac0a4bf713ab71ac8b9f449e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"code_schema","ip":[30,970],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f225b3099597956755bd3d8ef02b02ca79803dffac0a4bf713ab71ac8b9f449e","st":[65,1000,2],"unstructured":"yes","targets":["method_input:stop#/methods/stop/args"]},
"group#a5262640dbe8224edbdd143c1bab463f32359e97ee7117aca6d9586120c08528":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"infrastructure","ip":[10,990],"pii":[190,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a5262640dbe8224edbdd143c1bab463f32359e97ee7117aca6d9586120c08528","st":[65,1000,2],"unstructured":"yes","targets":["method_result:stop#/methods/stop/returns"]},
"group#5efc62d192978ae6d144fd2b7a2d808b46efe1ad87d1ab00231606f85f7487cc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"infrastructure","ip":[10,990],"pii":[260,740]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5efc62d192978ae6d144fd2b7a2d808b46efe1ad87d1ab00231606f85f7487cc","st":[66,790,3],"unstructured":"yes","targets":["method_result:stop#/methods/stop/returns/properties/message"]},
"group#59dfbb2384f420670896db042d6e4d4ecbe07c60ce6514a7e4c8c6dfbc406c07":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"59dfbb2384f420670896db042d6e4d4ecbe07c60ce6514a7e4c8c6dfbc406c07","st":[1,1000,3],"unstructured":"no","targets":["method_result:stop#/methods/stop/returns/properties/stopped"]},
"group#7aedfce99db015173446484f74c471ab50f8bfe72e3a4181ca76973ad7a8fdb5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"7aedfce99db015173446484f74c471ab50f8bfe72e3a4181ca76973ad7a8fdb5","st":[1,990,3],"unstructured":"no","targets":["method_result:stop#/methods/stop/returns/properties/was_running"]},
"group#33bafa1f34e28aee5924bd2de301e4c871495f7c5a7afbf9ffcdf15a38da7b89":{"direct_pii":"no","domain":"audit","evidence":[{"chunk_id":"chk_ver_a4bf287e6c75ef47a792e631_structured-v2_1514","chunk_sha256":"ff1c6f384a81234fa753d65da6a9776f19ad4000efcc4fd7ba4e310aa97c2637","source_sha256":"9324021d5d88aeb4ba8f52dd225321bbc64ccc52af0270f9c1b26f1be18ed8ea","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_a4bf287e6c75ef47a792e631"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":570,"context":"compliance_audit"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"33bafa1f34e28aee5924bd2de301e4c871495f7c5a7afbf9ffcdf15a38da7b89","st":[65,1000,2],"unstructured":"no","targets":["signal:broker_event#/signals/0/payload"]},
"group#1ab995b9affbb7d602afe489f702b4d2be9577fa292c00adc5463443b1e9b502":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_db79870fcd0bbb3af6509698_structured-v3_3","chunk_sha256":"ef2486bbe1da6811b5b4be79d49ac12baa848d6959a66ef34117fe6166e23742","source_sha256":"ad1a439d70503d5d12d804157aa38cbe39e219765a1e9567365ef10462297372","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/au/au-2.md","version_id":"ver_db79870fcd0bbb3af6509698"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":470,"context":"structural_metadata"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"1ab995b9affbb7d602afe489f702b4d2be9577fa292c00adc5463443b1e9b502","st":[58,1000,2],"unstructured":"no","targets":["signal:broker_event#/signals/0/payload/additionalProperties"]},
"group#04709e8e4c6e284b4b9b0c807da6c0992d2ded4b6f0bce42c854f2b0cd4edf27":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"compliance_audit","ip":[10,990],"pii":[300,690]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"04709e8e4c6e284b4b9b0c807da6c0992d2ded4b6f0bce42c854f2b0cd4edf27","st":[24,810,3],"unstructured":"yes","targets":["signal:broker_event#/signals/0/payload/properties/client_ref"]},
"group#9f4f741273c8365e25a4a263d863a6154cddb9f9e532c990063f4cca68c04dd6":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"compliance_audit","ip":[20,980],"pii":[590,480]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"9f4f741273c8365e25a4a263d863a6154cddb9f9e532c990063f4cca68c04dd6","st":[24,510,3],"unstructured":"yes","targets":["signal:broker_event#/signals/0/payload/properties/detail_ref"]},
"group#ead6515d52e5edea6388eeb45dd58d41312e147afd7f65086450c5cc57d20cac":{"direct_pii":"no","domain":"audit","evidence":[{"chunk_id":"chk_ver_ea67b73902df68053fc810de_structured-v3_2","chunk_sha256":"2dd74dd8f1152878e8a118fa4678899bf6183b2414b811b93009e2be7fb7165c","source_sha256":"1eca2bb40dd3e1a9e30293e24f56bb78c2472605001d918d280d293132fd5b2e","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/au/au-3.md","version_id":"ver_ea67b73902df68053fc810de"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"action","source_fingerprint":"ead6515d52e5edea6388eeb45dd58d41312e147afd7f65086450c5cc57d20cac","st":[19,880,3],"unstructured":"yes","targets":["signal:broker_event#/signals/0/payload/properties/event_type"]},
"group#d984436c9f2c6714659779c377e6df0dee3b3aa9de06c01b44eee8d1362c72cb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"compliance_audit","ip":[20,980],"pii":[250,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"d984436c9f2c6714659779c377e6df0dee3b3aa9de06c01b44eee8d1362c72cb","st":[57,590,3],"unstructured":"yes","targets":["signal:broker_event#/signals/0/payload/properties/topic_ref"]}
}"####,
    }
}
// End source-owned Jev field context.
