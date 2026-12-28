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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c7a1407ae2ef5f0af0183a260dbe0cdbf24e5e4394b17f69ab6f146f63a9835c","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// EMQX's MCP Bridge is intentionally not installed. The only external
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"933744be732c6f5587be88427c5df1fe7239b191dcca7266caf72ee9a8d6f26d","st":[57,810,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub id: String,
    pub r#type: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[20,980],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"4f7b5a5d4fa82221e134da021366f2ace6dad0a9bc1406b39ececb43760fecbd","st":[66,510,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub bind: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"91c18d503147efd083b9ea36eedb8efeb5b64877cd9c660a8c8d1760fcbc39cf","st":[1,940,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ pub running: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"998d9dab041f40b7871253040a71aaf4e3a459a2495ee2a12b5424677c8fc001","st":[8,850,3],"unstructured":"no","semantic_type_hint":"count"} */ pub current_connections: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"6e3de7c1a4bcb12c4e7fa2a226a65cf5c85160e3a701d3661fab1591dd99efbd","st":[8,900,3],"unstructured":"no","semantic_type_hint":"count"} */ pub max_connections: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"85a153799e803c8f2c57272bf8e06d1087e8d319e50f2a77867e87295fcf5c8a","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ pub is_loopback_or_uds: bool,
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"infrastructure","ip":[20,980],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6e2edc54637d4220a2212c66da128ad72d49d592cfb0b1a19f9ec086a64c3a6d","st":[66,460,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"infrastructure","ip":[30,970],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1e9831a466379b5696e8b1ea9ef45cf243f2a317b75fed6d8f49041cce35d117","st":[71,960,1],"unstructured":"yes","semantic_type_hint":"uri"} */ pub url: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"2cd86e3e3b40620a57a4c280ff952281802c622d42f44e12d4f8ce809bed8338","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ pub enable: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"246b34d96a2f8dbe4785eda6307f0651e72672662565a44777be5310a963d97f","st":[64,960,1],"unstructured":"yes","semantic_type_hint":"status"} */ pub status: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"infrastructure","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a0047f78686ca1fd9b64cac24d43e4384b31a2f1330e169906d34d4a97d433fe","st":[3,1000,3],"unstructured":"yes","semantic_type_hint":"collection"} */ pub hooks: Vec<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0892c8c599ccecf6503ed56be3f12d5748e3767763fae85d27f6bb08d1e349ae","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ pub is_local: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"identity_access","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bddd13d5e4721c1106ccd6b80046d4b0338b04fe69f57357a04882d6f67aa92a","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ pub transport_authenticated: bool,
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
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"yes","review_required":true,"routing":{"confidence":760,"context":"identity_access","decisions":{"direct_pii":[840,2290],"linkable_pii":[840,2290],"restricted":[820,2430]},"ip":[30,980],"pii":[340,650]},"rubric":"field-context-v5-semantic-choice","secret":"yes","semantic_role":"credential","source_fingerprint":"cc419c64f796c3f18f0d4721b037bab1c0869f4692697909ca5555da0097127b","st":[10,500,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Private-view owner key; the topic is derived from it, never chosen.
    pub owner_key: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"workflow_operation","ip":[10,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a97eca8e894116b7a24d66175ce84b5783f4ae2f85f224990a3fccce12aa8f9f","st":[76,790,3],"unstructured":"no","semantic_type_hint":"version"} */ /// Scope revision that was committed to SHM before this wake.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"structural_metadata","ip":[20,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"4dad9db4d60ce3dcc6f2fcc59f1f1fbbcc485e821a1cb8f3d1e35a685e36b98e","st":[57,750,3],"unstructured":"unresolved","semantic_type_hint":"resource_identifier"} */ /// Set id: `[A-Za-z0-9_.-]`, at most 128 bytes.
    pub id: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_49","chunk_sha256":"07fdc98461e6826746d660691193ccf06124a8bb4dadb2a3c45757c1def3f99e","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":210,"context":"arbitrary_content"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"1c38e8be5f7c129143f8b15229c827ad791444732d0f3720a9a6f1c71d2c7fba","st":[66,850,3],"unstructured":"yes","semantic_type_hint":"text"} */ pub title: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"arbitrary_content","ip":[60,940],"pii":[330,680]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"6d0be78324bc76726336411089785aa124794d0cbe6aa5f56429cf034b2edb4b","st":[14,960,1],"unstructured":"yes","semantic_type_hint":"description"} */ #[serde(default)]
    pub description: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"code_schema","ip":[40,960],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9f32af17d737588b30e5c96340ba0791e34c76f55c7a85928910a058f2f1449c","st":[3,990,3],"unstructured":"yes","semantic_type_hint":"collection"} */ /// MCP tool names in this set.
    pub tools: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PublishToolsetsInput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"structural_metadata","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"9443e40775de99b0a6a72b7e061d4aacc23d07c29b3553eb59ce13db289977cb","st":[26,990,3],"unstructured":"yes","semantic_type_hint":"hash_digest"} */ /// Content hash of the captured view the sets were derived from.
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
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_501fd17bf51db5d87b4098e1_structured-v2_455","chunk_sha256":"42c308f3fee94ae44c23a2c9ce2a16bcf70412c8227263147498d10d14266277","source_sha256":"315eab4d8dab69940b20f818f476416be8b990eb18233a0e761b3126a53da626","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_501fd17bf51db5d87b4098e1"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":620,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"af9bf29ab50d6896830613d884adda9c6c8a3b015557f701a81e539de0ba69bd","st":[57,560,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// MQTT client id to disconnect (a revoked sled's doorbell connection).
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
"group#c7a1407ae2ef5f0af0183a260dbe0cdbf24e5e4394b17f69ab6f146f63a9835c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c7a1407ae2ef5f0af0183a260dbe0cdbf24e5e4394b17f69ab6f146f63a9835c","st":[1,1000,3],"unstructured":"no","targets":["state#/fields/mcp_gateway_installed"]},
"group#933744be732c6f5587be88427c5df1fe7239b191dcca7266caf72ee9a8d6f26d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"933744be732c6f5587be88427c5df1fe7239b191dcca7266caf72ee9a8d6f26d","st":[57,810,3],"unstructured":"yes","targets":["method_result:list_listeners#/methods/list_listeners/returns/$defs/EmqxListener/properties/id"]},
"group#4f7b5a5d4fa82221e134da021366f2ace6dad0a9bc1406b39ececb43760fecbd":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"infrastructure","ip":[20,980],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"4f7b5a5d4fa82221e134da021366f2ace6dad0a9bc1406b39ececb43760fecbd","st":[66,510,3],"unstructured":"yes","targets":["method_result:list_listeners#/methods/list_listeners/returns/$defs/EmqxListener/properties/bind"]},
"group#91c18d503147efd083b9ea36eedb8efeb5b64877cd9c660a8c8d1760fcbc39cf":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"91c18d503147efd083b9ea36eedb8efeb5b64877cd9c660a8c8d1760fcbc39cf","st":[1,940,3],"unstructured":"no","targets":["method_result:list_listeners#/methods/list_listeners/returns/$defs/EmqxListener/properties/running"]},
"group#998d9dab041f40b7871253040a71aaf4e3a459a2495ee2a12b5424677c8fc001":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"998d9dab041f40b7871253040a71aaf4e3a459a2495ee2a12b5424677c8fc001","st":[8,850,3],"unstructured":"no","targets":["method_result:list_listeners#/methods/list_listeners/returns/$defs/EmqxListener/properties/current_connections"]},
"group#6e3de7c1a4bcb12c4e7fa2a226a65cf5c85160e3a701d3661fab1591dd99efbd":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"6e3de7c1a4bcb12c4e7fa2a226a65cf5c85160e3a701d3661fab1591dd99efbd","st":[8,900,3],"unstructured":"no","targets":["method_result:list_listeners#/methods/list_listeners/returns/$defs/EmqxListener/properties/max_connections"]},
"group#85a153799e803c8f2c57272bf8e06d1087e8d319e50f2a77867e87295fcf5c8a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"85a153799e803c8f2c57272bf8e06d1087e8d319e50f2a77867e87295fcf5c8a","st":[1,1000,3],"unstructured":"no","targets":["method_result:list_listeners#/methods/list_listeners/returns/$defs/EmqxListener/properties/is_loopback_or_uds"]},
"group#6e2edc54637d4220a2212c66da128ad72d49d592cfb0b1a19f9ec086a64c3a6d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"infrastructure","ip":[20,980],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6e2edc54637d4220a2212c66da128ad72d49d592cfb0b1a19f9ec086a64c3a6d","st":[66,460,3],"unstructured":"yes","targets":["method_result:get_hook_status#/methods/get_hook_status/returns/$defs/EmqxExhookServer/properties/name","method_result:list_hooks#/methods/list_hooks/returns/$defs/EmqxExhookServer/properties/name"]},
"group#1e9831a466379b5696e8b1ea9ef45cf243f2a317b75fed6d8f49041cce35d117":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"infrastructure","ip":[30,970],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1e9831a466379b5696e8b1ea9ef45cf243f2a317b75fed6d8f49041cce35d117","st":[71,960,1],"unstructured":"yes","targets":["method_result:get_hook_status#/methods/get_hook_status/returns/$defs/EmqxExhookServer/properties/url","method_result:list_hooks#/methods/list_hooks/returns/$defs/EmqxExhookServer/properties/url"]},
"group#2cd86e3e3b40620a57a4c280ff952281802c622d42f44e12d4f8ce809bed8338":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"2cd86e3e3b40620a57a4c280ff952281802c622d42f44e12d4f8ce809bed8338","st":[1,1000,3],"unstructured":"no","targets":["method_result:get_hook_status#/methods/get_hook_status/returns/$defs/EmqxExhookServer/properties/enable","method_result:list_hooks#/methods/list_hooks/returns/$defs/EmqxExhookServer/properties/enable"]},
"group#246b34d96a2f8dbe4785eda6307f0651e72672662565a44777be5310a963d97f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"infrastructure","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"246b34d96a2f8dbe4785eda6307f0651e72672662565a44777be5310a963d97f","st":[64,960,1],"unstructured":"yes","targets":["method_result:get_hook_status#/methods/get_hook_status/returns/$defs/EmqxExhookServer/properties/status","method_result:list_hooks#/methods/list_hooks/returns/$defs/EmqxExhookServer/properties/status"]},
"group#a0047f78686ca1fd9b64cac24d43e4384b31a2f1330e169906d34d4a97d433fe":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"infrastructure","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a0047f78686ca1fd9b64cac24d43e4384b31a2f1330e169906d34d4a97d433fe","st":[3,1000,3],"unstructured":"yes","targets":["method_result:get_hook_status#/methods/get_hook_status/returns/$defs/EmqxExhookServer/properties/hooks","method_result:list_hooks#/methods/list_hooks/returns/$defs/EmqxExhookServer/properties/hooks"]},
"group#0892c8c599ccecf6503ed56be3f12d5748e3767763fae85d27f6bb08d1e349ae":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0892c8c599ccecf6503ed56be3f12d5748e3767763fae85d27f6bb08d1e349ae","st":[1,1000,3],"unstructured":"no","targets":["method_result:get_hook_status#/methods/get_hook_status/returns/$defs/EmqxExhookServer/properties/is_local","method_result:list_hooks#/methods/list_hooks/returns/$defs/EmqxExhookServer/properties/is_local"]},
"group#bddd13d5e4721c1106ccd6b80046d4b0338b04fe69f57357a04882d6f67aa92a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"identity_access","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bddd13d5e4721c1106ccd6b80046d4b0338b04fe69f57357a04882d6f67aa92a","st":[1,1000,3],"unstructured":"no","targets":["method_result:get_hook_status#/methods/get_hook_status/returns/$defs/EmqxExhookServer/properties/transport_authenticated","method_result:list_hooks#/methods/list_hooks/returns/$defs/EmqxExhookServer/properties/transport_authenticated"]},
"group#cc419c64f796c3f18f0d4721b037bab1c0869f4692697909ca5555da0097127b":{"direct_pii":"no","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"yes","review_required":true,"routing":{"confidence":760,"context":"identity_access","decisions":{"direct_pii":[840,2290],"linkable_pii":[840,2290],"restricted":[820,2430]},"ip":[30,980],"pii":[340,650]},"rubric":"field-context-v5-semantic-choice","secret":"yes","semantic_role":"credential","source_fingerprint":"cc419c64f796c3f18f0d4721b037bab1c0869f4692697909ca5555da0097127b","st":[10,500,3],"unstructured":"yes","targets":["method_input:publish_wake#/methods/publish_wake/args/properties/owner_key"]},
"group#a97eca8e894116b7a24d66175ce84b5783f4ae2f85f224990a3fccce12aa8f9f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"workflow_operation","ip":[10,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a97eca8e894116b7a24d66175ce84b5783f4ae2f85f224990a3fccce12aa8f9f","st":[76,790,3],"unstructured":"no","targets":["method_input:publish_wake#/methods/publish_wake/args/properties/seq"]},
"group#4dad9db4d60ce3dcc6f2fcc59f1f1fbbcc485e821a1cb8f3d1e35a685e36b98e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"structural_metadata","ip":[20,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"4dad9db4d60ce3dcc6f2fcc59f1f1fbbcc485e821a1cb8f3d1e35a685e36b98e","st":[57,750,3],"unstructured":"unresolved","targets":["method_input:publish_toolsets#/methods/publish_toolsets/args/$defs/AnnouncedToolset/properties/id"]},
"group#1c38e8be5f7c129143f8b15229c827ad791444732d0f3720a9a6f1c71d2c7fba":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_49","chunk_sha256":"07fdc98461e6826746d660691193ccf06124a8bb4dadb2a3c45757c1def3f99e","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":210,"context":"arbitrary_content"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"1c38e8be5f7c129143f8b15229c827ad791444732d0f3720a9a6f1c71d2c7fba","st":[66,850,3],"unstructured":"yes","targets":["method_input:publish_toolsets#/methods/publish_toolsets/args/$defs/AnnouncedToolset/properties/title"]},
"group#6d0be78324bc76726336411089785aa124794d0cbe6aa5f56429cf034b2edb4b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"arbitrary_content","ip":[60,940],"pii":[330,680]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"6d0be78324bc76726336411089785aa124794d0cbe6aa5f56429cf034b2edb4b","st":[14,960,1],"unstructured":"yes","targets":["method_input:publish_toolsets#/methods/publish_toolsets/args/$defs/AnnouncedToolset/properties/description"]},
"group#9f32af17d737588b30e5c96340ba0791e34c76f55c7a85928910a058f2f1449c":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"code_schema","ip":[40,960],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9f32af17d737588b30e5c96340ba0791e34c76f55c7a85928910a058f2f1449c","st":[3,990,3],"unstructured":"yes","targets":["method_input:publish_toolsets#/methods/publish_toolsets/args/$defs/AnnouncedToolset/properties/tools"]},
"group#9443e40775de99b0a6a72b7e061d4aacc23d07c29b3553eb59ce13db289977cb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"structural_metadata","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"9443e40775de99b0a6a72b7e061d4aacc23d07c29b3553eb59ce13db289977cb","st":[26,990,3],"unstructured":"yes","targets":["method_input:publish_toolsets#/methods/publish_toolsets/args/properties/view_id"]},
"group#af9bf29ab50d6896830613d884adda9c6c8a3b015557f701a81e539de0ba69bd":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_501fd17bf51db5d87b4098e1_structured-v2_455","chunk_sha256":"42c308f3fee94ae44c23a2c9ce2a16bcf70412c8227263147498d10d14266277","source_sha256":"315eab4d8dab69940b20f818f476416be8b990eb18233a0e761b3126a53da626","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_501fd17bf51db5d87b4098e1"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":620,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"af9bf29ab50d6896830613d884adda9c6c8a3b015557f701a81e539de0ba69bd","st":[57,560,3],"unstructured":"yes","targets":["method_input:kick_client#/methods/kick_client/args/properties/client_id"]},
"group#232cf006717af5aef87fee0a5c8cc32da6bf5e5a4bc76a0d094ba57e16f2aaaa":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"application_component","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"232cf006717af5aef87fee0a5c8cc32da6bf5e5a4bc76a0d094ba57e16f2aaaa","st":[71,900,3],"unstructured":"yes","targets":["state#/fields/api_base"]},
"group#8c6f6a2cdfcdc3e44eb67786f2d4ffe9b807c6e7fe0d5a031f1785db2f01ef17":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"application_component","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8c6f6a2cdfcdc3e44eb67786f2d4ffe9b807c6e7fe0d5a031f1785db2f01ef17","st":[76,960,3],"unstructured":"yes","targets":["state#/fields/broker_version"]},
"group#f815f8c51dd215a6ba6da6ed3f8a93bef2f3608b340a1d5635e14f9c2b197a90":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"application_component","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f815f8c51dd215a6ba6da6ed3f8a93bef2f3608b340a1d5635e14f9c2b197a90","st":[22,980,3],"unstructured":"yes","targets":["state#/fields/config_dir"]},
"group#a6d8b4070cba40f9f4805a7aae33a60adf3bbb28a5c9bd9f7ad9c1e569b254f9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"infrastructure","ip":[10,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a6d8b4070cba40f9f4805a7aae33a60adf3bbb28a5c9bd9f7ad9c1e569b254f9","st":[71,950,3],"unstructured":"yes","targets":["state#/fields/dashboard_url"]},
"group#71c0256498cdd5031b769524fc420129de646b81c761c9a688db84f78a8ce5d5":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"application_component","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"71c0256498cdd5031b769524fc420129de646b81c761c9a688db84f78a8ce5d5","st":[22,990,3],"unstructured":"yes","targets":["state#/fields/data_dir"]},
"group#5bda49d30349d9435c0518d24af5e618d3ed8856a80fb407582f69dda7afc3fd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"application_component","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5bda49d30349d9435c0518d24af5e618d3ed8856a80fb407582f69dda7afc3fd","st":[65,980,3],"unstructured":"yes","targets":["state#/fields/exhook"]},
"group#d836db4d597fa23855a7387a9e20d3254f7c24587a6c5ed4b8eb4fa20e102466":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"application_component","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"d836db4d597fa23855a7387a9e20d3254f7c24587a6c5ed4b8eb4fa20e102466","st":[70,400,3],"unstructured":"yes","targets":["state#/fields/exhook/field_type/object/proto"]},
"group#6e219c36849d489aa2deec79e6851e4c6bda9ba9d7ceb7c2c234edc878ea5160":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"application_component","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6e219c36849d489aa2deec79e6851e4c6bda9ba9d7ceb7c2c234edc878ea5160","st":[3,1000,3],"unstructured":"yes","targets":["state#/fields/exhook/field_type/object/registered_hooks"]},
"group#57a633a59bc94b16b1cfe7dd1475a270ec9f8e1662e78d0b1ddafee13ccb3a73":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"application_component","ip":[20,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"57a633a59bc94b16b1cfe7dd1475a270ec9f8e1662e78d0b1ddafee13ccb3a73","st":[66,670,3],"unstructured":"yes","targets":["state#/fields/exhook/field_type/object/registered_hooks/field_type/array"]},
"group#3a388ec1291ae26ec768973efc1243050afa0c1da32fb4da9d2d2d7f5fc00299":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"application_component","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3a388ec1291ae26ec768973efc1243050afa0c1da32fb4da9d2d2d7f5fc00299","st":[66,230,3],"unstructured":"yes","targets":["state#/fields/exhook/field_type/object/server_name"]},
"group#1f0efa0eb9002f5a6b6497a9f045a821d21e478fa8561ef47da9dbd0774a7c70":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"application_component","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1f0efa0eb9002f5a6b6497a9f045a821d21e478fa8561ef47da9dbd0774a7c70","st":[66,530,3],"unstructured":"yes","targets":["state#/fields/exhook/field_type/object/service"]},
"group#963f99874d2f8bab3512e41a17191d3435f3d465f3fc3955e33adc181c13e81b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"application_component","ip":[20,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"963f99874d2f8bab3512e41a17191d3435f3d465f3fc3955e33adc181c13e81b","st":[70,500,3],"unstructured":"yes","targets":["state#/fields/exhook/field_type/object/target"]},
"group#4f0c556b09c6ca3af01b7e8fef4fd715a5ecd17de14b775cf99a64e9254c8b2d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"application_component","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"4f0c556b09c6ca3af01b7e8fef4fd715a5ecd17de14b775cf99a64e9254c8b2d","st":[66,420,3],"unstructured":"yes","targets":["state#/fields/exhook/field_type/object/transport"]},
"group#669c17d0639b5773a734dfa1f51664f45395f09e88128b9ff670ce015c3bca2e":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"application_component","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"669c17d0639b5773a734dfa1f51664f45395f09e88128b9ff670ce015c3bca2e","st":[3,980,3],"unstructured":"yes","targets":["state#/fields/listeners"]},
"group#486b1b95e0929b5cd5132f158a5986ce8f6567fc6919888bcfaa9b7ef0994061":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"structural_metadata","ip":[10,990],"pii":[160,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"486b1b95e0929b5cd5132f158a5986ce8f6567fc6919888bcfaa9b7ef0994061","st":[65,960,3],"unstructured":"yes","targets":["state#/fields/listeners/field_type/array"]},
"group#16a5dd499d2d8be124702c26ec89b5706cbc8a57405348498a44d015c758203a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"16a5dd499d2d8be124702c26ec89b5706cbc8a57405348498a44d015c758203a","st":[70,330,3],"unstructured":"yes","targets":["state#/fields/listeners/field_type/array/object/bind"]},
"group#28738aefc303c5ebd55c3b4c07fcfcb122dc0dd07b4ea68f49b796fb509601c1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"infrastructure","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"28738aefc303c5ebd55c3b4c07fcfcb122dc0dd07b4ea68f49b796fb509601c1","st":[57,660,3],"unstructured":"yes","targets":["state#/fields/listeners/field_type/array/object/id"]},
"group#0d74da54d8dfe81b1426b8536230f39b39add20962e8e61356d1015409cc3858":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0d74da54d8dfe81b1426b8536230f39b39add20962e8e61356d1015409cc3858","st":[19,780,3],"unstructured":"yes","targets":["state#/fields/listeners/field_type/array/object/type"]},
"group#94142cf10a2a382f445fb0d1f434ca7e81c5a675a42feffc4ab20516a6893a08":{"direct_pii":"unresolved","domain":"observability","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"application_component","ip":[10,1000],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"94142cf10a2a382f445fb0d1f434ca7e81c5a675a42feffc4ab20516a6893a08","st":[22,990,3],"unstructured":"yes","targets":["state#/fields/log_dir"]},
"group#400f7001bf05d9535579b074739f422ff8620809a3e540cc0fe7e0c1bc6bc220":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"application_component","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"400f7001bf05d9535579b074739f422ff8620809a3e540cc0fe7e0c1bc6bc220","st":[76,1000,3],"unstructured":"yes","targets":["state#/fields/plugin_version"]},
"group#e8379c27b9dc02ad31637c1d676e997d8679b0179cdc69946c050f0b93d2f57b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"application_component","ip":[20,980],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e8379c27b9dc02ad31637c1d676e997d8679b0179cdc69946c050f0b93d2f57b","st":[66,310,3],"unstructured":"yes","targets":["state#/fields/service_name"]},
"group#835bc8c9da7a9725340c165041b729ca10a29ee5aba7ef1802c1075c7a28cc8f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"application_component","ip":[20,980],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"835bc8c9da7a9725340c165041b729ca10a29ee5aba7ef1802c1075c7a28cc8f","st":[66,740,3],"unstructured":"yes","targets":["state#/fields/software"]},
"group#3f3138382b9f3057e09e21d2f993bae6cb57d5c6779415d9f1c54f92ead47bd2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"code_schema","ip":[30,980],"pii":[170,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3f3138382b9f3057e09e21d2f993bae6cb57d5c6779415d9f1c54f92ead47bd2","st":[65,1000,2],"unstructured":"yes","targets":["method_input:configure_hooks#/methods/configure_hooks/args"]},
"group#0542fad2d959887bc991cf6907e564fb90f07ee8bdea40bd0031afbb5f197709":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"code_schema","ip":[30,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0542fad2d959887bc991cf6907e564fb90f07ee8bdea40bd0031afbb5f197709","st":[58,840,3],"unstructured":"yes","targets":["method_input:configure_hooks#/methods/configure_hooks/args/$defs/ExhookTarget"]},
"group#d09cad6d457e1422460f9e4f6bd752794f2d841b85081421473ca67ffc9c544d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"code_schema","ip":[20,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d09cad6d457e1422460f9e4f6bd752794f2d841b85081421473ca67ffc9c544d","st":[58,1000,2],"unstructured":"yes","targets":["method_input:configure_hooks#/methods/configure_hooks/args/$defs/ExhookTarget/oneOf/0"]},
"group#baeea8ff3543c4274fa60ab0ab259ca7afc401456679fa4417676048b369d601":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_12dd515a3c8580167b322aff_structured-v3_2","chunk_sha256":"9ddde483c6303dceea812adf3e05579fff91d2430b50c6d4aead581d9ecc9d48","source_sha256":"7dd6adfa9f076fe3038a42160de1b0d8cee247823ca67ead2706acbff29dc490","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/cm/cm-7.md","version_id":"ver_12dd515a3c8580167b322aff"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":600,"context":"application_component"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"baeea8ff3543c4274fa60ab0ab259ca7afc401456679fa4417676048b369d601","st":[1,1000,3],"unstructured":"no","targets":["method_input:configure_hooks#/methods/configure_hooks/args/properties/enable"]},
"group#6f903e4f9857f718e3e7a599114352d2dce26e32b70c2a5715d16cefc6597a7f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"application_component","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6f903e4f9857f718e3e7a599114352d2dce26e32b70c2a5715d16cefc6597a7f","st":[3,1000,3],"unstructured":"yes","targets":["method_input:configure_hooks#/methods/configure_hooks/args/properties/hooks"]},
"group#b11d660dcd2399d76f99ef901e22cdab9c97c5f620f9253da19d1ea95eed66d6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"application_component","ip":[20,980],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b11d660dcd2399d76f99ef901e22cdab9c97c5f620f9253da19d1ea95eed66d6","st":[66,720,3],"unstructured":"yes","targets":["method_input:configure_hooks#/methods/configure_hooks/args/properties/hooks/items"]},
"group#15cbfa11cf5956adc19c68c30995e60efac3e8709ccb767841c61aacf665097f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"application_component","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"15cbfa11cf5956adc19c68c30995e60efac3e8709ccb767841c61aacf665097f","st":[57,250,3],"unstructured":"yes","targets":["method_input:configure_hooks#/methods/configure_hooks/args/properties/server_name"]},
"group#de15f3c8edbf47b388b664da22bed407ec3dcea8bc87abbf26bec4414577d9c9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"application_component","ip":[30,970],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"de15f3c8edbf47b388b664da22bed407ec3dcea8bc87abbf26bec4414577d9c9","st":[59,940,3],"unstructured":"yes","targets":["method_input:configure_hooks#/methods/configure_hooks/args/properties/target"]},
"group#cdf7856664879fa609483f6d5b5aff21ce4e735c29ff1b684cb700d2ef1d7b29":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"code_schema","ip":[20,980],"pii":[130,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cdf7856664879fa609483f6d5b5aff21ce4e735c29ff1b684cb700d2ef1d7b29","st":[65,1000,2],"unstructured":"yes","targets":["method_result:configure_hooks#/methods/configure_hooks/returns"]},
"group#aa270abf9f8a0b76ab9e3b63d51fa3a5bf2987d9847e17ee10dad0006c38097b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"application_component","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"aa270abf9f8a0b76ab9e3b63d51fa3a5bf2987d9847e17ee10dad0006c38097b","st":[1,1000,3],"unstructured":"no","targets":["method_result:configure_hooks#/methods/configure_hooks/returns/properties/configured"]},
"group#c29284c87f60c872e55ca047cc00ea60347736bac9b755acc83e8e3eb15e8cb6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"application_component","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c29284c87f60c872e55ca047cc00ea60347736bac9b755acc83e8e3eb15e8cb6","st":[1,1000,3],"unstructured":"no","targets":["method_result:configure_hooks#/methods/configure_hooks/returns/properties/is_local"]},
"group#41bb92caea0c8f76d8baa3df82fb56f496457843f72326f76beedb983e690e9d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":280,"context":"application_component","ip":[20,980],"pii":[190,810]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"41bb92caea0c8f76d8baa3df82fb56f496457843f72326f76beedb983e690e9d","st":[66,670,3],"unstructured":"yes","targets":["method_result:configure_hooks#/methods/configure_hooks/returns/properties/message"]},
"group#6902c7d2d25cceaf2b80002cc34ba290ebc0216b948e546b4e577145e27c4876":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"application_component","ip":[20,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6902c7d2d25cceaf2b80002cc34ba290ebc0216b948e546b4e577145e27c4876","st":[57,650,3],"unstructured":"yes","targets":["method_result:configure_hooks#/methods/configure_hooks/returns/properties/server_name"]},
"group#19c4e9d4206b5f569639b94ce46ae2114e2aa07a240c4cd660bc351d2c906a69":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"code_schema","ip":[20,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"19c4e9d4206b5f569639b94ce46ae2114e2aa07a240c4cd660bc351d2c906a69","st":[65,1000,2],"unstructured":"yes","targets":["method_input:get_hook_status#/methods/get_hook_status/args"]},
"group#f1ce039e3753b6446b904f2c6b6360a23a2772f1eadf153b6b29b42a2a6fbe71":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"application_component","ip":[20,980],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f1ce039e3753b6446b904f2c6b6360a23a2772f1eadf153b6b29b42a2a6fbe71","st":[57,720,3],"unstructured":"yes","targets":["method_input:get_hook_status#/methods/get_hook_status/args/properties/server_name"]},
"group#54f052e659449140adb1e12efb4eac5887d2b01744a39de5bd83f97b428632c3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"code_schema","ip":[20,980],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"54f052e659449140adb1e12efb4eac5887d2b01744a39de5bd83f97b428632c3","st":[65,1000,2],"unstructured":"yes","targets":["method_result:get_hook_status#/methods/get_hook_status/returns"]},
"group#0e123c9da752ffbb045df4acb730b466ac93034da047ba0d812e3335a75d74b4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"code_schema","ip":[30,980],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0e123c9da752ffbb045df4acb730b466ac93034da047ba0d812e3335a75d74b4","st":[65,830,3],"unstructured":"yes","targets":["method_result:get_hook_status#/methods/get_hook_status/returns/$defs/EmqxExhookServer","method_result:list_hooks#/methods/list_hooks/returns/$defs/EmqxExhookServer"]},
"group#beaa7d4a091c8850b3a99e8643563f1a47910e4fc203fcf6cdfdc8309f314993":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"structural_metadata","ip":[30,970],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"beaa7d4a091c8850b3a99e8643563f1a47910e4fc203fcf6cdfdc8309f314993","st":[66,690,3],"unstructured":"yes","targets":["method_result:get_hook_status#/methods/get_hook_status/returns/$defs/EmqxExhookServer/properties/hooks/items","method_result:list_hooks#/methods/list_hooks/returns/$defs/EmqxExhookServer/properties/hooks/items"]},
"group#e8d0a502cdc77da5f3e4e4a21b5e76fd02b2788f034508538481f3e271b7c1cd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"application_component","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"e8d0a502cdc77da5f3e4e4a21b5e76fd02b2788f034508538481f3e271b7c1cd","st":[1,1000,3],"unstructured":"no","targets":["method_result:get_hook_status#/methods/get_hook_status/returns/properties/found"]},
"group#3b867f5a7fc4ab7cc2725312c41805947216d431afd8a9d604408d6ee68c0dcc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"application_component","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3b867f5a7fc4ab7cc2725312c41805947216d431afd8a9d604408d6ee68c0dcc","st":[65,800,3],"unstructured":"unresolved","targets":["method_result:get_hook_status#/methods/get_hook_status/returns/properties/server"]},
"group#3443269bb368b273339707623124e83d0961a6bbce4b583c3f359eede3d9049e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"code_schema","ip":[20,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3443269bb368b273339707623124e83d0961a6bbce4b583c3f359eede3d9049e","st":[59,1000,2],"unstructured":"yes","targets":["method_result:get_hook_status#/methods/get_hook_status/returns/properties/server/anyOf/0"]},
"group#bd513b307c1a214023470de958ea4978282c8a882124286e2a98249698aa8d13":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"structural_metadata","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bd513b307c1a214023470de958ea4978282c8a882124286e2a98249698aa8d13","st":[40,1000,2],"unstructured":"no","targets":["method_result:get_hook_status#/methods/get_hook_status/returns/properties/server/anyOf/1"]},
"group#5845400e3b3e9f165be6c3c17d2970efd97d5ae8a0dc041bd268c9232c2d4444":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"code_schema","ip":[20,980],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5845400e3b3e9f165be6c3c17d2970efd97d5ae8a0dc041bd268c9232c2d4444","st":[65,1000,2],"unstructured":"yes","targets":["method_input:get_mcp_status#/methods/get_mcp_status/args"]},
"group#af9cfa7382473eff9b4c360408bbe635a5774c9be33c2daa7ca01c9b00a67bc6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":260,"context":"code_schema","ip":[20,980],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"af9cfa7382473eff9b4c360408bbe635a5774c9be33c2daa7ca01c9b00a67bc6","st":[65,1000,2],"unstructured":"yes","targets":["method_result:get_mcp_status#/methods/get_mcp_status/returns"]},
"group#bdc013edcf6f126e2e4758f5b2006b589173cf48bf98116e2c757299ab4342b4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"application_component","ip":[20,980],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"bdc013edcf6f126e2e4758f5b2006b589173cf48bf98116e2c757299ab4342b4","st":[71,890,3],"unstructured":"yes","targets":["method_result:get_mcp_status#/methods/get_mcp_status/returns/properties/external_mcp_endpoint"]},
"group#efc6067e2c02715a81c2cb2a8d4bbd0e1c7993a0e876b083217dfdb7bf2447f6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"application_component","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"efc6067e2c02715a81c2cb2a8d4bbd0e1c7993a0e876b083217dfdb7bf2447f6","st":[1,1000,3],"unstructured":"no","targets":["method_result:get_mcp_status#/methods/get_mcp_status/returns/properties/gateway_enabled"]},
"group#f89d8264ede1628922a3bd869549a21d2c789510bb1bbb5886a203adabc1c34b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"application_component","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"f89d8264ede1628922a3bd869549a21d2c789510bb1bbb5886a203adabc1c34b","st":[1,990,3],"unstructured":"no","targets":["method_result:get_mcp_status#/methods/get_mcp_status/returns/properties/gateway_installed"]},
"group#8889a8094b012e13dbbc18a81e474a2b29468bed99f34d3b052df41d043fa99f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"application_component","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8889a8094b012e13dbbc18a81e474a2b29468bed99f34d3b052df41d043fa99f","st":[76,1000,3],"unstructured":"yes","targets":["method_result:get_mcp_status#/methods/get_mcp_status/returns/properties/gateway_version"]},
"group#a1ffa691db6f8b7c895e13d7ca21de510bf565f0871863fcf5ab632042c07424":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"application_component","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a1ffa691db6f8b7c895e13d7ca21de510bf565f0871863fcf5ab632042c07424","st":[1,1000,3],"unstructured":"no","targets":["method_result:get_mcp_status#/methods/get_mcp_status/returns/properties/internal_transport_only"]},
"group#bda7e0b003e9e70d906c475b721e5d9cd6d0ca00169dc24c6c1b8c323abcffe1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"application_component","ip":[30,970],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"bda7e0b003e9e70d906c475b721e5d9cd6d0ca00169dc24c6c1b8c323abcffe1","st":[66,590,3],"unstructured":"yes","targets":["method_result:get_mcp_status#/methods/get_mcp_status/returns/properties/topic_prefix"]},
"group#0f2bcc5bbc46989de178547df1b780cc6e7b9fccccf67e53ca083e90220491b8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"structural_metadata","ip":[0,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0f2bcc5bbc46989de178547df1b780cc6e7b9fccccf67e53ca083e90220491b8","st":[65,1000,2],"unstructured":"yes","targets":["method_input:get_status#/methods/get_status/args"]},
"group#01ad29b1f2d7e30047fa9c62be0e53665cd7dfd72a765310ee1e0698d78ae797":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"infrastructure","ip":[10,990],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"01ad29b1f2d7e30047fa9c62be0e53665cd7dfd72a765310ee1e0698d78ae797","st":[65,1000,2],"unstructured":"yes","targets":["method_result:get_status#/methods/get_status/returns"]},
"group#a56d5850eca3680dcaccb55c095f9276c4e4a97c00a6e3d08aa7a33b0e6f63db":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"a56d5850eca3680dcaccb55c095f9276c4e4a97c00a6e3d08aa7a33b0e6f63db","st":[64,990,3],"unstructured":"yes","targets":["method_result:get_status#/methods/get_status/returns/properties/cluster_status"]},
"group#dc9052e0cc73c37ce5fa1302ae8c762cca6ef795f76d32c8b7f38d80d2b47a68":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"application_component","ip":[20,980],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"dc9052e0cc73c37ce5fa1302ae8c762cca6ef795f76d32c8b7f38d80d2b47a68","st":[22,980,3],"unstructured":"yes","targets":["method_result:get_status#/methods/get_status/returns/properties/config_dir"]},
"group#53eeda531e707393a82e5b38c106c5f3bc5ede1e51a02cb837fa609087b36cd6":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"53eeda531e707393a82e5b38c106c5f3bc5ede1e51a02cb837fa609087b36cd6","st":[8,810,3],"unstructured":"no","targets":["method_result:get_status#/methods/get_status/returns/properties/connections_current"]},
"group#ce8b63927a916ea162c86882bcf868be9399b619e66bb747e9067a9a2763dedf":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"application_component","ip":[20,990],"pii":[220,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"ce8b63927a916ea162c86882bcf868be9399b619e66bb747e9067a9a2763dedf","st":[22,980,3],"unstructured":"yes","targets":["method_result:get_status#/methods/get_status/returns/properties/data_dir"]},
"group#6374904d9fd8497aed6e8c15992dd735483191915100fe27774dcbdee71e4277":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6374904d9fd8497aed6e8c15992dd735483191915100fe27774dcbdee71e4277","st":[8,920,3],"unstructured":"no","targets":["method_result:get_status#/methods/get_status/returns/properties/listeners_active"]},
"group#6ff661df5362aad94eef7f99f64de7321dc09eff59d1da14d46aa19add5f7188":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"infrastructure","ip":[10,990],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"6ff661df5362aad94eef7f99f64de7321dc09eff59d1da14d46aa19add5f7188","st":[57,590,3],"unstructured":"yes","targets":["method_result:get_status#/methods/get_status/returns/properties/node_name"]},
"group#7b2f2938cd14a02b53375de9799b661fde9f952245e47e1fb1282db3d8d6a2a6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7b2f2938cd14a02b53375de9799b661fde9f952245e47e1fb1282db3d8d6a2a6","st":[30,640,3],"unstructured":"no","targets":["method_result:get_status#/methods/get_status/returns/properties/pid"]},
"group#c9773eb45c60eed23c62b11b2a966679e10f7da22a72b95779e18ef558aa8f44":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"c9773eb45c60eed23c62b11b2a966679e10f7da22a72b95779e18ef558aa8f44","st":[1,990,3],"unstructured":"no","targets":["method_result:get_status#/methods/get_status/returns/properties/running"]},
"group#d977a564ca0883215ce85e6ee0f4885eacc21dcec23a5502f0a162b8e25f485f":{"direct_pii":"unresolved","domain":"observability","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d977a564ca0883215ce85e6ee0f4885eacc21dcec23a5502f0a162b8e25f485f","st":[17,960,3],"unstructured":"no","targets":["method_result:get_status#/methods/get_status/returns/properties/uptime_seconds"]},
"group#3c86aee1b2221228f2aecb0298b496a3073c846e58b174722f65448ea598aa35":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"application_component","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3c86aee1b2221228f2aecb0298b496a3073c846e58b174722f65448ea598aa35","st":[76,960,1],"unstructured":"yes","targets":["method_result:get_status#/methods/get_status/returns/properties/version"]},
"group#ad5366d13806131e2c58f327ef7928e9ad854558966d23af94335c85f80093fc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"code_schema","ip":[10,990],"pii":[240,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ad5366d13806131e2c58f327ef7928e9ad854558966d23af94335c85f80093fc","st":[65,1000,2],"unstructured":"yes","targets":["method_input:kick_client#/methods/kick_client/args"]},
"group#d10288563792e01ad2aa4a2e21f6b6776fcac17b8dca5c09d03a02392522c60a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"code_schema","ip":[20,990],"pii":[140,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d10288563792e01ad2aa4a2e21f6b6776fcac17b8dca5c09d03a02392522c60a","st":[58,1000,2],"unstructured":"no","targets":["method_input:kick_client#/methods/kick_client/args/additionalProperties"]},
"group#c4d91e8fdfdaec594a016b8e7a6357009d63dce68e10cc63f80e60168882e14a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"infrastructure","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c4d91e8fdfdaec594a016b8e7a6357009d63dce68e10cc63f80e60168882e14a","st":[65,1000,2],"unstructured":"yes","targets":["method_result:kick_client#/methods/kick_client/returns"]},
"group#f4fa649617ee775d2a0c84572733c3b0efd5a12056c0dd957aabb669401afac2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"workflow_operation","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"f4fa649617ee775d2a0c84572733c3b0efd5a12056c0dd957aabb669401afac2","st":[1,1000,3],"unstructured":"no","targets":["method_result:kick_client#/methods/kick_client/returns/properties/kicked"]},
"group#80619f35af50a5cc58d1014cb733fa10ad371b7a3131062ad48f1a8916d27e10":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"infrastructure","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"80619f35af50a5cc58d1014cb733fa10ad371b7a3131062ad48f1a8916d27e10","st":[1,1000,3],"unstructured":"no","targets":["method_result:kick_client#/methods/kick_client/returns/properties/was_connected"]},
"group#b368ed5a33decbf456fc52a9ec642f12e555504435291e94cd2ccd64347b0ef1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"structural_metadata","ip":[20,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b368ed5a33decbf456fc52a9ec642f12e555504435291e94cd2ccd64347b0ef1","st":[65,1000,2],"unstructured":"yes","targets":["method_input:list_hooks#/methods/list_hooks/args"]},
"group#b74de3b04165d4ac09996f9350a1ef348e34ededf93e7e5c0220e2791684d3ca":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":260,"context":"code_schema","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b74de3b04165d4ac09996f9350a1ef348e34ededf93e7e5c0220e2791684d3ca","st":[65,1000,2],"unstructured":"yes","targets":["method_result:list_hooks#/methods/list_hooks/returns"]},
"group#d2d10e28b24c4a1cf1e9e626accde95138d583c0844fb74bb1797844e837a080":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"application_component","ip":[10,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d2d10e28b24c4a1cf1e9e626accde95138d583c0844fb74bb1797844e837a080","st":[3,1000,3],"unstructured":"yes","targets":["method_result:list_hooks#/methods/list_hooks/returns/properties/exhook_servers"]},
"group#342462595e67339ff438fb6294b8d58dafd7b068a5caf1b889d3d48703b6acd5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"structural_metadata","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"342462595e67339ff438fb6294b8d58dafd7b068a5caf1b889d3d48703b6acd5","st":[59,1000,2],"unstructured":"yes","targets":["method_result:list_hooks#/methods/list_hooks/returns/properties/exhook_servers/items"]},
"group#90d964cb424423a6a1a6020cbfb66a457e384fe5dfff2b8c26015e7e55e4ec82":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"application_component","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"90d964cb424423a6a1a6020cbfb66a457e384fe5dfff2b8c26015e7e55e4ec82","st":[8,970,3],"unstructured":"no","targets":["method_result:list_hooks#/methods/list_hooks/returns/properties/total_hooks"]},
"group#77999bdbf67303f199c576c649eb6705d2c58eddd01fdb95d28170134fdf9c14":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"code_schema","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"77999bdbf67303f199c576c649eb6705d2c58eddd01fdb95d28170134fdf9c14","st":[65,1000,2],"unstructured":"yes","targets":["method_input:list_listeners#/methods/list_listeners/args"]},
"group#9f1895eb0c1532fb570a76353e2c5ed0649d0817dd1bb66be3944504e7c8f051":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"infrastructure","ip":[20,990],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9f1895eb0c1532fb570a76353e2c5ed0649d0817dd1bb66be3944504e7c8f051","st":[65,1000,2],"unstructured":"yes","targets":["method_result:list_listeners#/methods/list_listeners/returns"]},
"group#42ebf841e483c7d326341a09298f4c269b4c6974fa9f7d8ecde2e5e2ebda1e22":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"code_schema","ip":[30,980],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"42ebf841e483c7d326341a09298f4c269b4c6974fa9f7d8ecde2e5e2ebda1e22","st":[65,870,3],"unstructured":"unresolved","targets":["method_result:list_listeners#/methods/list_listeners/returns/$defs/EmqxListener"]},
"group#db6620a7eff734ad13b265b51ee2596beaf712edeaaf2bee04e3ad0cb149ff57":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"infrastructure","ip":[10,990],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"db6620a7eff734ad13b265b51ee2596beaf712edeaaf2bee04e3ad0cb149ff57","st":[19,820,3],"unstructured":"yes","targets":["method_result:list_listeners#/methods/list_listeners/returns/$defs/EmqxListener/properties/type"]},
"group#284e4452c9b1ee37f19c14ec4ccaba0aa43af02d8e1f370149207971c8bbc8ab":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"284e4452c9b1ee37f19c14ec4ccaba0aa43af02d8e1f370149207971c8bbc8ab","st":[1,1000,3],"unstructured":"no","targets":["method_result:list_listeners#/methods/list_listeners/returns/properties/all_loopback_or_uds"]},
"group#445c64f203d7422e2d79aca0873518ec291d3090109cc153e7dc5e5eecabb7fe":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[10,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"445c64f203d7422e2d79aca0873518ec291d3090109cc153e7dc5e5eecabb7fe","st":[3,960,3],"unstructured":"yes","targets":["method_result:list_listeners#/methods/list_listeners/returns/properties/listeners"]},
"group#44a88a78a609b931519a8daa423303ef2c167c4e469a0ec0ea7afe2be5932c37":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"infrastructure","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"44a88a78a609b931519a8daa423303ef2c167c4e469a0ec0ea7afe2be5932c37","st":[59,1000,2],"unstructured":"yes","targets":["method_result:list_listeners#/methods/list_listeners/returns/properties/listeners/items"]},
"group#17face847479c28d9e27bcd01e17eaad8d65badb32453224a295bf5566b089ed":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"17face847479c28d9e27bcd01e17eaad8d65badb32453224a295bf5566b089ed","st":[8,870,3],"unstructured":"no","targets":["method_result:list_listeners#/methods/list_listeners/returns/properties/total_connections"]},
"group#935c54dacaddedd6e435f5e1a5942a5df44cdb69520fddd529bc76bf2ef19a01":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":200,"context":"code_schema","ip":[60,950],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"935c54dacaddedd6e435f5e1a5942a5df44cdb69520fddd529bc76bf2ef19a01","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:publish_toolsets#/methods/publish_toolsets/args"]},
"group#aeb0245d4604d84513aaba440d28d4acc59d602325799b75597414159dd0b7f4":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"code_schema","ip":[50,950],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"aeb0245d4604d84513aaba440d28d4acc59d602325799b75597414159dd0b7f4","st":[65,880,3],"unstructured":"unresolved","targets":["method_input:publish_toolsets#/methods/publish_toolsets/args/$defs/AnnouncedToolset"]},
"group#ea6c662d581b197ac53bba6bf435eb14e880d4ce8f4565420507d8ec3e1674d7":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"code_schema","ip":[30,970],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ea6c662d581b197ac53bba6bf435eb14e880d4ce8f4565420507d8ec3e1674d7","st":[58,1000,2],"unstructured":"no","targets":["method_input:publish_toolsets#/methods/publish_toolsets/args/$defs/AnnouncedToolset/additionalProperties"]},
"group#f5deed9c0ef560617e407f03af687537908feceb6749a6134064146c5ae8b42a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"code_schema","ip":[50,950],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f5deed9c0ef560617e407f03af687537908feceb6749a6134064146c5ae8b42a","st":[66,800,3],"unstructured":"yes","targets":["method_input:publish_toolsets#/methods/publish_toolsets/args/$defs/AnnouncedToolset/properties/tools/items"]},
"group#52c2922320cd77a42478f28ce7923f090b2b5543b78e13008c75a3bf5cbc6db4":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"code_schema","ip":[30,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"52c2922320cd77a42478f28ce7923f090b2b5543b78e13008c75a3bf5cbc6db4","st":[58,1000,2],"unstructured":"no","targets":["method_input:publish_toolsets#/methods/publish_toolsets/args/additionalProperties"]},
"group#e26e5fc7eb42ea1610e272a89904ec080adf650e43405846cd7ee7f7cd113112":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"code_schema","ip":[60,950],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e26e5fc7eb42ea1610e272a89904ec080adf650e43405846cd7ee7f7cd113112","st":[3,980,3],"unstructured":"unresolved","targets":["method_input:publish_toolsets#/methods/publish_toolsets/args/properties/sets"]},
"group#4326a8501a4571cd99cd8be92a81b0600559a96b7a9cd1a2f3314f6b8faa998a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"code_schema","ip":[50,950],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4326a8501a4571cd99cd8be92a81b0600559a96b7a9cd1a2f3314f6b8faa998a","st":[59,1000,2],"unstructured":"unresolved","targets":["method_input:publish_toolsets#/methods/publish_toolsets/args/properties/sets/items"]},
"group#a31744ad99d29dc8eef03fe60531725b892a8b25d0ca33d0ba424f2316fda268":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"code_schema","ip":[40,970],"pii":[160,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a31744ad99d29dc8eef03fe60531725b892a8b25d0ca33d0ba424f2316fda268","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:publish_toolsets#/methods/publish_toolsets/returns"]},
"group#8deb30ce532df75eee8e3b6c2bf3fcc0adb80fe47c43860185b032085224969b":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"structural_metadata","ip":[10,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8deb30ce532df75eee8e3b6c2bf3fcc0adb80fe47c43860185b032085224969b","st":[24,580,3],"unstructured":"yes","targets":["method_result:publish_toolsets#/methods/publish_toolsets/returns/properties/message_id"]},
"group#94919716b2939c22b3ac8abf79f3c06a37bf02d5e4d6fb4cf977c7c49c6de072":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"workflow_operation","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"94919716b2939c22b3ac8abf79f3c06a37bf02d5e4d6fb4cf977c7c49c6de072","st":[1,1000,3],"unstructured":"no","targets":["method_result:publish_toolsets#/methods/publish_toolsets/returns/properties/published"]},
"group#4c47e6eb40e66d6ec6264f3749389548d2a332d4993083626b466db6fc3814d2":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":220,"context":"structural_metadata","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"4c47e6eb40e66d6ec6264f3749389548d2a332d4993083626b466db6fc3814d2","st":[8,930,3],"unstructured":"no","targets":["method_result:publish_toolsets#/methods/publish_toolsets/returns/properties/sets"]},
"group#14858c177542c41d0f5e96dc35207bddc3cb9ac3be5044f6aa10bfd6d4c6fffa":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":240,"context":"structural_metadata","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"14858c177542c41d0f5e96dc35207bddc3cb9ac3be5044f6aa10bfd6d4c6fffa","st":[8,950,3],"unstructured":"no","targets":["method_result:publish_toolsets#/methods/publish_toolsets/returns/properties/tools"]},
"group#c465009ef267b0067de08484be4bd798ac00d546621269ea741fa972e7ce24f2":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":220,"context":"structural_metadata","ip":[20,980],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c465009ef267b0067de08484be4bd798ac00d546621269ea741fa972e7ce24f2","st":[57,540,3],"unstructured":"yes","targets":["method_result:publish_toolsets#/methods/publish_toolsets/returns/properties/topic"]},
"group#aa5011032965ed313c5bae8c75d8d3568e489f985c2dfc0d240f379c1f3e22d8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"code_schema","ip":[90,920],"pii":[210,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"aa5011032965ed313c5bae8c75d8d3568e489f985c2dfc0d240f379c1f3e22d8","st":[65,1000,2],"unstructured":"yes","targets":["method_input:publish_wake#/methods/publish_wake/args"]},
"group#c5a70ca86449b5f6400b1a715ee3ac96a2a08abfa37ada725c4075b900a845d7":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"code_schema","ip":[50,960],"pii":[230,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c5a70ca86449b5f6400b1a715ee3ac96a2a08abfa37ada725c4075b900a845d7","st":[58,1000,2],"unstructured":"no","targets":["method_input:publish_wake#/methods/publish_wake/args/additionalProperties"]},
"group#665013c7e3b4c0fb3562e691321d125b53d6bb0eea1c63bdb4b40d1058efd086":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":240,"context":"structural_metadata","ip":[20,980],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"665013c7e3b4c0fb3562e691321d125b53d6bb0eea1c63bdb4b40d1058efd086","st":[65,1000,2],"unstructured":"yes","targets":["method_result:publish_wake#/methods/publish_wake/returns"]},
"group#9e4c412aa0d3fc8f2d24da90d8da644ec4447fb0ca6433a120fdad58458a89ba":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"structural_metadata","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"9e4c412aa0d3fc8f2d24da90d8da644ec4447fb0ca6433a120fdad58458a89ba","st":[24,660,3],"unstructured":"yes","targets":["method_result:publish_wake#/methods/publish_wake/returns/properties/message_id"]},
"group#f7c281226c0e50d48a531c51ed57771ed14b4e266e68cc45fd83f4e3426fabd0":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"workflow_operation","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"f7c281226c0e50d48a531c51ed57771ed14b4e266e68cc45fd83f4e3426fabd0","st":[1,1000,3],"unstructured":"no","targets":["method_result:publish_wake#/methods/publish_wake/returns/properties/published"]},
"group#46097958e3dd57e6a86db1f6adfc60882f2da440ea081cb479e33932605d733c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":240,"context":"structural_metadata","ip":[20,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"46097958e3dd57e6a86db1f6adfc60882f2da440ea081cb479e33932605d733c","st":[57,460,3],"unstructured":"yes","targets":["method_result:publish_wake#/methods/publish_wake/returns/properties/topic"]},
"group#08aabf604dfe560e41a39598f6b9b16d45984967a0b30396cddec61b25671935":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"infrastructure","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"08aabf604dfe560e41a39598f6b9b16d45984967a0b30396cddec61b25671935","st":[65,1000,2],"unstructured":"yes","targets":["method_input:restart#/methods/restart/args"]},
"group#952ab687f8c7aabe3c31adbf9499162d2dd2091dcf644e98e1b64c7405a3d079":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"infrastructure","ip":[10,990],"pii":[170,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"952ab687f8c7aabe3c31adbf9499162d2dd2091dcf644e98e1b64c7405a3d079","st":[65,1000,2],"unstructured":"yes","targets":["method_result:restart#/methods/restart/returns"]},
"group#5908cfb1e87b27cb25818884f9b6589f93a44aad1349645b7c3c4105df9e6cdc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"infrastructure","ip":[10,990],"pii":[210,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5908cfb1e87b27cb25818884f9b6589f93a44aad1349645b7c3c4105df9e6cdc","st":[66,780,3],"unstructured":"yes","targets":["method_result:restart#/methods/restart/returns/properties/message"]},
"group#e0fbb04188d5775639130df226b5f344a8faab075958d4cec1e048395d740e4a":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"infrastructure","ip":[10,990],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e0fbb04188d5775639130df226b5f344a8faab075958d4cec1e048395d740e4a","st":[28,640,3],"unstructured":"yes","targets":["method_result:restart#/methods/restart/returns/properties/node_name"]},
"group#0d1f8130793cb060320ccdf8db67b1530c4548e395ec9fc19784f5745d0cf9df":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":790,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0d1f8130793cb060320ccdf8db67b1530c4548e395ec9fc19784f5745d0cf9df","st":[57,560,3],"unstructured":"no","targets":["method_result:restart#/methods/restart/returns/properties/pid"]},
"group#ea124c269d3b2d90e63e8826e6d0f9885acc6d9aead0fadb14a69d238c9bd5c6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"infrastructure","ip":[0,1000],"pii":[30,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ea124c269d3b2d90e63e8826e6d0f9885acc6d9aead0fadb14a69d238c9bd5c6","st":[17,750,3],"unstructured":"no","targets":["method_result:restart#/methods/restart/returns/properties/previous_uptime"]},
"group#98c9faa435f226bfbabaab818ce1c15a8b1e1e5ce7e4c017abbe130a2b2a0f5f":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"infrastructure","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"98c9faa435f226bfbabaab818ce1c15a8b1e1e5ce7e4c017abbe130a2b2a0f5f","st":[1,1000,3],"unstructured":"no","targets":["method_result:restart#/methods/restart/returns/properties/restarted"]},
"group#09d9a29f3d9302ec6e1b49f8c04639ef838766447512735a9648d10be3716424":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"09d9a29f3d9302ec6e1b49f8c04639ef838766447512735a9648d10be3716424","st":[17,950,3],"unstructured":"no","targets":["method_result:restart#/methods/restart/returns/properties/uptime_seconds"]},
"group#eb66838f75340dfb6b00344715ae1def6d263798f61257fb04e6f282c6ef80e6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"infrastructure","ip":[20,990],"pii":[120,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"eb66838f75340dfb6b00344715ae1def6d263798f61257fb04e6f282c6ef80e6","st":[65,1000,2],"unstructured":"yes","targets":["method_input:start#/methods/start/args"]},
"group#00d78a8a882959ecbf9bab3331f63fd762d7d83aa234734b3cd49f495b8d96b1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"infrastructure","ip":[10,990],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"00d78a8a882959ecbf9bab3331f63fd762d7d83aa234734b3cd49f495b8d96b1","st":[65,1000,2],"unstructured":"yes","targets":["method_result:start#/methods/start/returns"]},
"group#1b571673b92a3ffd480f92790f8a6b587a4f805eafe07ea43eafa477c6c261d8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"infrastructure","ip":[10,990],"pii":[180,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1b571673b92a3ffd480f92790f8a6b587a4f805eafe07ea43eafa477c6c261d8","st":[66,740,3],"unstructured":"yes","targets":["method_result:start#/methods/start/returns/properties/message"]},
"group#b22e88b45228ff55f6bd8ce86cac45ac13b8c9125a46b0e33e4583eacabb8683":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"b22e88b45228ff55f6bd8ce86cac45ac13b8c9125a46b0e33e4583eacabb8683","st":[28,390,3],"unstructured":"yes","targets":["method_result:start#/methods/start/returns/properties/node_name"]},
"group#62b0bdc772649b385b0d8d7616417a90024642b78822655633af2d52c5317c56":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"62b0bdc772649b385b0d8d7616417a90024642b78822655633af2d52c5317c56","st":[57,630,3],"unstructured":"no","targets":["method_result:start#/methods/start/returns/properties/pid"]},
"group#416b8ee2600cd1ae885bac9dff0ae9f1d7d95424db3325693ce9e6427f354a38":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"416b8ee2600cd1ae885bac9dff0ae9f1d7d95424db3325693ce9e6427f354a38","st":[1,1000,3],"unstructured":"no","targets":["method_result:start#/methods/start/returns/properties/started"]},
"group#93f50fffc59c111103d1fe2d3fa9036d147ce74fb5a93ac4c41a238ef6cd4e7e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"93f50fffc59c111103d1fe2d3fa9036d147ce74fb5a93ac4c41a238ef6cd4e7e","st":[17,910,3],"unstructured":"no","targets":["method_result:start#/methods/start/returns/properties/uptime_seconds"]},
"group#bcc616f7b360300041afc77c0affdccbaeece5a8bc565b3b591bea7a9560db24":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"code_schema","ip":[30,970],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"bcc616f7b360300041afc77c0affdccbaeece5a8bc565b3b591bea7a9560db24","st":[65,1000,2],"unstructured":"yes","targets":["method_input:stop#/methods/stop/args"]},
"group#aea9737694678ec43c5867fe02745bbb16562844888d4a002b49bb782f657292":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"infrastructure","ip":[10,990],"pii":[190,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"aea9737694678ec43c5867fe02745bbb16562844888d4a002b49bb782f657292","st":[65,1000,2],"unstructured":"yes","targets":["method_result:stop#/methods/stop/returns"]},
"group#0875545fc7009562be87dc266855f62b838dae6cf0837a84e190aaf563428a2e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"infrastructure","ip":[10,990],"pii":[260,740]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0875545fc7009562be87dc266855f62b838dae6cf0837a84e190aaf563428a2e","st":[66,790,3],"unstructured":"yes","targets":["method_result:stop#/methods/stop/returns/properties/message"]},
"group#c1ce050b0b7020df2b0f4d2e39656b20a4d6e3e6323b1785ef88790904283129":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c1ce050b0b7020df2b0f4d2e39656b20a4d6e3e6323b1785ef88790904283129","st":[1,1000,3],"unstructured":"no","targets":["method_result:stop#/methods/stop/returns/properties/stopped"]},
"group#f05d6680f42e00c155701da76c20ba50aabb099ac8d433f6d41f0d8a016bc679":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"f05d6680f42e00c155701da76c20ba50aabb099ac8d433f6d41f0d8a016bc679","st":[1,990,3],"unstructured":"no","targets":["method_result:stop#/methods/stop/returns/properties/was_running"]},
"group#f0d65348911f47ac475b27525c0a1afb754952507dc8de5be0ee013d25f31557":{"direct_pii":"no","domain":"audit","evidence":[{"chunk_id":"chk_ver_a4bf287e6c75ef47a792e631_structured-v2_1514","chunk_sha256":"ff1c6f384a81234fa753d65da6a9776f19ad4000efcc4fd7ba4e310aa97c2637","source_sha256":"9324021d5d88aeb4ba8f52dd225321bbc64ccc52af0270f9c1b26f1be18ed8ea","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_a4bf287e6c75ef47a792e631"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":570,"context":"compliance_audit"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"f0d65348911f47ac475b27525c0a1afb754952507dc8de5be0ee013d25f31557","st":[65,1000,2],"unstructured":"no","targets":["signal:broker_event#/signals/0/payload"]},
"group#1848d78ffc133644b24910093f24694c167fd7c905e82274ca0d37355773967c":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_db79870fcd0bbb3af6509698_structured-v3_3","chunk_sha256":"ef2486bbe1da6811b5b4be79d49ac12baa848d6959a66ef34117fe6166e23742","source_sha256":"ad1a439d70503d5d12d804157aa38cbe39e219765a1e9567365ef10462297372","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/au/au-2.md","version_id":"ver_db79870fcd0bbb3af6509698"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":470,"context":"structural_metadata"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"1848d78ffc133644b24910093f24694c167fd7c905e82274ca0d37355773967c","st":[58,1000,2],"unstructured":"no","targets":["signal:broker_event#/signals/0/payload/additionalProperties"]},
"group#3d6588e8f654287d6fa79f1ae8ea40bae2fc05ec0772b9faa278164bb9d9e343":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"compliance_audit","ip":[10,990],"pii":[300,690]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3d6588e8f654287d6fa79f1ae8ea40bae2fc05ec0772b9faa278164bb9d9e343","st":[24,810,3],"unstructured":"yes","targets":["signal:broker_event#/signals/0/payload/properties/client_ref"]},
"group#6a1569689de0f7c25c561b836dfb571d35ad6f53aa7775f0fd80532f06178ee5":{"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"compliance_audit","ip":[20,980],"pii":[590,480]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"6a1569689de0f7c25c561b836dfb571d35ad6f53aa7775f0fd80532f06178ee5","st":[24,510,3],"unstructured":"yes","targets":["signal:broker_event#/signals/0/payload/properties/detail_ref"]},
"group#d88714cfddf882d2c6e5ae40312ec7a51f8b7d74fce936764faac611e065a3fd":{"direct_pii":"no","domain":"audit","evidence":[{"chunk_id":"chk_ver_ea67b73902df68053fc810de_structured-v3_2","chunk_sha256":"2dd74dd8f1152878e8a118fa4678899bf6183b2414b811b93009e2be7fb7165c","source_sha256":"1eca2bb40dd3e1a9e30293e24f56bb78c2472605001d918d280d293132fd5b2e","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/au/au-3.md","version_id":"ver_ea67b73902df68053fc810de"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"action","source_fingerprint":"d88714cfddf882d2c6e5ae40312ec7a51f8b7d74fce936764faac611e065a3fd","st":[19,880,3],"unstructured":"yes","targets":["signal:broker_event#/signals/0/payload/properties/event_type"]},
"group#8e4b682dddaa0bf5855a1c81b3a3f691f294d0093aeded8bfe80213c322fd00a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"compliance_audit","ip":[20,980],"pii":[250,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"8e4b682dddaa0bf5855a1c81b3a3f691f294d0093aeded8bfe80213c322fd00a","st":[57,590,3],"unstructured":"yes","targets":["signal:broker_event#/signals/0/payload/properties/topic_ref"]}
}"####,
    }
}
// End source-owned Jev field context.
